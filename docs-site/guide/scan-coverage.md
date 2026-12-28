# Scan coverage

Is the perimeter complete? For every repository and image you see, when each scanner last produced a
result — and, for every imported forge, the repositories that no target follows. *(Vectispire 2.1.)*

![Scan coverage: freshness thresholds, per-scanner coverage state across targets, CSV exports and missing forge repositories.](../assets/screens/en/scan-coverage.png)

## Why this screen exists

**A green verdict can hide a scan that never ran.** A target's verdict reads its open issues. A target
whose secret detector has failed for three months has no open secret, and passes. This screen says,
scanner by scanner, when each one last succeeded, so that the absence shows.

It is under *Compliance & evidence* in the navigation, as **Scan coverage**. Every account reads it,
over the targets it sees; the audit reader reads it over every target, since the completeness of the
perimeter is the question an auditor asks. It carries dates and names, never a finding.

## Three states per scanner, never two

Each repository is judged on the five built-in scanners — Syft (the inventory), Grype (the
vulnerabilities), Gitleaks (the secrets), Semgrep (the code) and Checkov (the infrastructure as
code); an image on Syft and Grype alone, the others being marked *not applicable*. For each, the
finished scans say one of three things:

- **it ran** — its result was recorded. A scanner that ran and found nothing *succeeded*: an empty
  result is a result;
- **it failed** — its step failed, or the whole scan failed. A failure is absent, not empty, and is
  never counted as a success;
- **it never ran** — no finished scan carries it: not asked, or nothing for it to read.

Against the window you choose (*Stale after*, 30 days by default), each scanner is then:

| State | Meaning |
|---|---|
| current | a success within the window |
| stale | its last success is older, and its latest attempt did not fail |
| failing | no success within the window, and its latest attempt failed |
| never ran | not one success nor failure |

A cell says which in words, with the date of the last success; when the latest attempt failed, it says
when — even for a scanner still *current* thanks to an earlier success.

## The flags and the filters

A target is flagged **never scanned** (not one finished scan), **a scanner never ran**, **failing** or
**stale**; a target with none is **covered**. The figures at the top count every target you see; the
filters (state, kind) choose the rows of the table, a hundred at a time.

**Export the coverage (CSV)** downloads every target the filters admit, one row per target and
scanner, so that a spreadsheet filters on either.

## Forges: repositories never imported

Shown to the superuser, administrators, the CISO, auditors and the audit reader. For every forge
connection, its latest listing — the one the connection made from
[Forge connections](../administration/forge-connections.md) — is compared with the targets: a
repository of the forge that no target follows (neither imported from that connection nor added at the
same clone address) is named.

- **complete** — the listing read every namespace: what it names is all that is missing;
- **incomplete** — the listing stopped short, or could not read some namespaces: what it names is
  missing, and there may be more;
- **unknown** — the forge did not answer its latest listing, or was never listed. Nothing is known of
  what is missing, and the screen draws no list: *unknown* is not *nothing missing*.

The listing's date is shown, and flagged when it is older than the window. The screen never calls a
forge itself: request a new listing from the forge connections screen. **Export the inventory (CSV)**
downloads it, one row per missing repository and one per forge with none or unknown.

## Known limits

- Syft and Grype record a failure under one step (`dependencies`): a failed step with no SBOM kept
  counts against both.
- A scan from before the examined types were recorded (an old Vectispire 1 scan) proves nothing but its
  SBOM.

## Related

- [Certified scope](certified-scope.md) — what the certification covers, against the declared count.
- [Scans](scans.md) — a scan's evidence, scanner by scanner.
