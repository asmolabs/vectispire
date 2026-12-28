# Exports

What gets a finding out of the dashboard and in front of the person who can act on it.

## Downloading from the screens

Every document below is a button on the screen it belongs to. **The file is read with your session and
then offered to save** — a *Save <file name>* link appears under the buttons once it is ready. The session
travels in a request header, never in the link: a link to the route would carry no session, and a token
written into an address ends in proxy logs and the browser's history. **A refusal is said where the button
was**, with the server's reason — a scan with no SBOM has no attestation, a target you may not see is not
found — so a download never fails in silence.

**A button appears only for a role the route serves:**

| Where | Documents | Offered to |
|---|---|---|
| A scan's page, **Documents** | SBOM (when the scan has one), in-toto attestation, CSAF advisory, CycloneDX VEX | every account but the audit reader |
| **History**, a repository's dossier | the dossier as PDF (beside its CSV), OpenVEX beside each completed scan | every account but the audit reader |
| **Repositories** and **Images**, **Export** on a row | complete CSV and report, posture (PDF), OpenVEX, CSAF 2.0 | every account but the audit reader |
| **Repositories** and **Images**, **SBOM** on a row | the latest SBOM and its CycloneDX VEX | every account but the audit reader |
| **Compliance**, *Exports and signatures* | the audit report (PDF), the OpenVEX, CSAF 2.0 and CycloneDX VEX advisories, the signing key, the signature check | every account but the audit reader |
| **Compliance**, *Exports and signatures* | the evidence bundle (ZIP) | the governance readers: superuser, administrator, CISO, auditor |
| A scan's page, **Evidence** | the scan's signed evidence (ZIP) | every account that acts, and the auditor |

The audit reader reaches nothing but the audit trail, so none of these is offered to it.

## SARIF 2.1.0

For GitHub code scanning, GitLab and Azure DevOps.

This is the export that matters most in practice, because it puts the finding **on the pull
request that introduced it** rather than on a dashboard somebody visits on Thursdays. A
finding annotated on the diff gets fixed; the same finding in a list gets triaged.

## OpenVEX

A VEX document built from your triage decisions — what you assessed as not affected, and
why.

Hand it to whoever consumes your SBOM. Without it they re-derive your entire backlog from
your dependency list and arrive at conclusions you already investigated and dismissed.

## How a triage reads in VEX

OpenVEX, CSAF and CycloneDX VEX — per scan, per project and for the whole estate — all read an
issue's triage through the same table, so the same issue says the same thing in every signed
document ([decision 0041](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0041-will-not-fix-is-not-not-affected.md)):

| Triage | CycloneDX `analysis` | OpenVEX | CSAF `product_status` |
|---|---|---|---|
| under review, pending approval | `in_triage` | `under_investigation` | `under_investigation` |
| affected | `exploitable` | `affected` | `known_affected` |
| will not fix — risk accepted | `exploitable`, response `will_not_fix` | `affected`, action statement "Will not fix: …" | `known_affected`, remediation `no_fix_planned` |
| not affected, with a justification | `not_affected` and its CycloneDX justification | `not_affected` and the justification | `known_not_affected` and the justification as a flag |
| not affected, without a justification | `in_triage` | `under_investigation` | `under_investigation` |
| fixed, or the issue resolved | `resolved` | `fixed` | `fixed` |

- **An accepted risk is exported as exposure.** The customer is owed the answer *affected, no fix
  planned* — not a clearance nobody argued.
- **A justification is never invented.** A *not affected* recorded without one — older or imported
  rows — leaves as under investigation: nobody made that claim. CycloneDX gets its own vocabulary
  (`code_not_present`, `code_not_reachable`, `requires_environment`, `protected_by_mitigating_control`),
  which its schema accepts where OpenVEX's labels are not.
- **A request awaiting approval is under investigation everywhere**, until somebody grants it.

In SARIF, the three settled statuses — not affected, will not fix, fixed — are marked suppressed, so
a code-scanning view stops showing what was decided.

## Complete exports of a target

For a person or an auditor: every issue of a repository or an image with **the tool that reported it, its
description, the proposed remediation and its whole triage history**. **Export**, beside the target's name
on the repositories and images screens, chooses the language (English or French) and the issues (all, open
or resolved), then saves:

- **Complete CSV** — one row per issue: identifier, severity, CVSS and its vector, EPSS, KEV, OWASP category,
  tool and its version, component, file and line, description, link, state and dates, the remediation (what
  to do, the version to reach, the command), the triage (status, justification, comment, who, when, until
  when) and every decision on one line each, separated by ` | `. The headers are the API's, the same in both
  languages; the sentences are in the language chosen. A cell a spreadsheet would evaluate is forced to text.
- **Report (PDF)** — a summary (issues by severity, the tools, how many are triaged), then **one block per
  issue**, most severe first, grouped by severity: the facts, the description, the remediation on a coloured
  block, the triage and its five latest decisions. A block that would not fit at the foot of a page starts on
  the next. Past 1,000 issues, the document details the 1,000 most severe and says the CSV carries them all.

**The remediation is this product's, never a model's**: an export does not ask a model once per issue, and a
document handed to an auditor says only what was recorded — the component and the fixed version for a
vulnerability, end of life or licence; revoke and rotate for a secret; the rule or the check, and the place,
for code and configuration.

On the API — a session or an integration key holding the `export` scope, refused as the other exports (a
target you may not see is not found):

```bash
curl -H "X-API-Key: $KEY" -o issues.csv \
  "https://vectispire.example.org/api/v1/targets/repository/42/issues-complete.csv?language=fr&state=open"
curl -H "X-API-Key: $KEY" -o issues.pdf \
  "https://vectispire.example.org/api/v1/targets/repository/42/issues-report.pdf"
```

`issues.csv` and `posture.pdf`, below, are unchanged: pipelines read them.

The same panel offers, under **Posture and VEX**, the target's **posture (PDF)** — of the issues chosen
above — and its triage decisions as **OpenVEX** and **CSAF 2.0**. The two VEX documents state every
decision whatever issues are chosen: a VEX filtered to open issues would say nothing of what it left out.
They are saved as `vectispire-<kind>-<id>.posture.pdf`, `.openvex.json` and `.csaf.json`, from
`GET /api/v1/targets/{kind}/{id}/posture.pdf`, `…/vex` and `…/issues.csaf.json`.

## CSV

Issues as a flat file, for the analysis somebody wants to run in their own tool.

## SBOM

The SBOM exactly as the cataloguer produced it, unmodified.

Worth being clear about why it is not reshaped: an SBOM is evidence, and evidence that
passed through a transformation is evidence about the transformation too.

A scan's page downloads its SBOM. For a repository's latest one, **SBOM** on the repository's row in
**Repositories** opens a dialog that first names the scan the documents come from — the newest
completed scan that has an SBOM, the rule of `vectispire-cli.sh sbom --repo-id` — and then downloads
its SBOM (`vectispire-scan-<id>.sbom.json`) or its CycloneDX document with VEX. When the newest
completed scan has no SBOM, the dialog says the documents come from an older one; when none of the
repository's completed scans among its fifty newest has one, or it has no completed scan, it says so
and offers nothing. In Vectispire 2 the dialog asks one route,
`GET /api/v1/repositories/{id}/sbom/latest`, which a pipeline can ask too; Vectispire 1.0's screen read
the scans one by one and stopped after five.

**SBOM** on an image's row in **Images** opens the same dialog, by the same rule. No route names an
image's latest SBOM, so the screen reads the image's fifty newest scans and then the completed ones one by
one, newest first, until one carries an SBOM — five at most. Past five without one, the dialog says that
none of those five carries one, which stays true.

A scan's page lists its **Documents**: the SBOM when the scan has one (and says so when it has none), the
in-toto attestation of what produced the result, the findings as a CSAF advisory, and the components in
CycloneDX with their VEX analysis — saved as `vectispire-scan-<id>.sbom.json`, `.attestation.json`,
`.csaf.json` and `.cyclonedx-vex.json`. A scan with no SBOM names no artefact to attest: its attestation is
refused, and the page says why.

## Scan evidence {#scan-evidence}

How one scan was made, and what its scanners actually said — for an auditor who asks for proof that
Syft, Grype, Semgrep and Gitleaks were run correctly, rather than a description of how they would be
([decision 0049](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0049-each-scan-keeps-its-evidence.md)). **Download evidence** on a scan's page saves it with your session; a pipeline
asks `GET /api/v1/scans/{id}/evidence` with an integration key holding the `export` scope.

```bash
curl -H "X-API-Key: $KEY" -o evidence.zip https://vectispire.example.org/api/v1/scans/42/evidence
unzip evidence.zip -d evidence && cd evidence
cosign verify-blob --key public-key.pub --signature evidence.json.sig evidence.json
```

`VERIFY.txt` in the zip repeats these commands, and the one that checks every raw file against the
SHA-256 the signed `evidence.json` lists for it: one signature covers them all.

**What it holds**:

- `evidence.json` — the scan, its target, the commit cloned (or the image digest pulled), and for each
  scanner that ran: the image reference and the digest the runtime resolved, the tool's version, start,
  end and exit code, and what it read — Grype's database (build date, schema, checksum), Semgrep's rule
  set and the digest of the rules it was given, the digest of the Gitleaks configuration. A field the tool
  or the runtime did not report is `null`, never guessed. A scanner that did not run has no entry;
- `raw/syft.json`, `raw/grype.json`, `raw/semgrep.json`, `raw/gitleaks.redacted.json`, `raw/checkov.json`
  — each scanner's JSON, for those that ran: Syft's and Grype's as they printed it, the others parsed,
  redacted (below) and written again;
- `evidence.json.sig` and `VERIFY.txt`.

**What it never holds: a secret's value.** Gitleaks' report is cut down on the executor, before it leaves
the agent, to the fields that locate a finding — rule, description, file, lines and columns, entropy,
tags, fingerprint — and every other field is removed, a field a later Gitleaks adds included. No hash of
the value is kept either. Semgrep's output loses the source lines it quotes (`extra.lines` and each
metavariable's `abstract_content`, the data-flow trace, the suggested fixes, and the digests computed over
matched code), since its rules include secret detectors; Checkov's loses its code blocks. `evidence.json`
lists the fields removed, and an output that cannot be read to be redacted is not kept at all.

**Bounded, never cut short**: a scanner's output above 16 MiB compressed (`VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`, see [Configuration](../reference/configuration.md#scanners)) is not kept; `evidence.json`
keeps its SHA-256 and size and says so. **Retention** removes the raw files with the scan's SBOM
([Maintenance](../administration/maintenance.md)); the provenance stays, and `evidence.json` says when
the files were removed. A scan made by an agent older than 1.0.0-rc.3 has no provenance, and says so.

**Who may take one**: an account that may act (not the platform governor) or an auditor, on a scan whose
target they see. Anybody else is told the scan does not exist (404). Each download is audited
(`SCAN_EVIDENCE_EXPORTED`) and sent to the SIEM as `VECTI-SEC-041`. The provenance alone — no raw file —
is shown on the scan's page to anybody who sees the scan, in its **Provenance** card; **Download evidence**
is in an **Evidence** card above the occurrences, only for the roles above. A scan whose executor reported nothing says so there, rather
than listing no scanner.

## Documents written for people

Two PDF reports, written to be read rather than parsed:

- a target's **posture** — where it stands now;
- its **detection and triage history** — what was found, and what was decided about it.

See [History and evidence](history.md).

## Compliance evidence bundle

A cryptographically signed ZIP, covered under [Compliance](compliance.md).

## Project export

A whole project as one signed JSON document — the input a [report plugin](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0035-report-plugins.md)
receives, and what an organisation writes its own plugin against. **Download the export**, in the
**Reports** section of the project's page ([below](#reports)), saves it with your session; a pipeline asks
the route with an integration key holding the `export` scope.

```bash
curl -H "X-API-Key: $KEY" -o export.zip https://vectispire.example.org/api/v1/projects/42/export
unzip export.zip                       # export.json and export.json.sig
cosign verify-blob --key public-key.pub --signature export.json.sig export.json
```

`public-key.pub` is `/api/v1/crypto/public-key.pub`, the key every Vectispire document is signed with.

**What it holds**, every part present even when empty — an empty list means "nothing", `null` means
"not recorded", never zero: the project and the repositories and images filed in it; each target's
newest completed scan (what it examined, what failed, each plugin's state) and the gate's last verdict;
every issue that is not resolved, with its triage decision; counts per type, severity, state and triage
status, resolved issues included; the consolidated components; the project's compliance state; and the
checklist statements — each signed-off one with the digest of its signed package, and the open revision
marked `draft`.

**What it never holds**: source code or anything quoted from it — an issue's text travels only for
vulnerabilities, licences and end of life, never a secret's or a rule's message; a secret's value; a
credential (a token in a repository URL is masked); an evidence file's bytes (named by SHA-256); an
e-mail address — people appear by account id and display name, and a display name that is an address
is left out.

**Who may take one**: an account that may act (not the platform governor) or an auditor, who sees the
**whole** project, its images included. Anybody else is told the project does not exist (404), the same
words as for a project that does not. An integration key restricted to one repository never sees a whole
project. Each download is audited (`PROJECT_EXPORTED`) and sent to the SIEM as `VECTI-SEC-032`.

**Bounded, never cut short**: over 100,000 issues or components, or 64 MiB of JSON, the export is
refused (409 `project-export-too-large`, naming the part, the figure and the bound) rather than signed
incomplete.

**Its schema** is `vectispire-project-export`, versioned `MAJOR.MINOR` and stated in the export's first
two fields. The installation serves the one it produces at `/api/v1/schemas/project-export/1`; the file
is [`v1.schema.json`](https://github.com/asmolabs/vectispire/blob/main/vectispire-rust/crates/vectispire-domain-delivery/assets/schemas/project-export/v1.schema.json)
in the source. A minor only adds optional fields: a plugin must ignore what it does not know. A major is
a new file, and the release notes say when one appears and when the previous one stops being produced.

## Reports

A **report** is your organisation's own document — a checklist in your security function's spreadsheet
layout, a quarterly summary in your management's template — rendered from a project's export by a
[report plugin](../administration/report-plugins.md) your administrators registered and approved.
Vectispire gives the plugin the export, checks the file it writes, and signs it with the platform's key.
Reports live on the project's page, in the **Reports** section.

![A project's Reports section: the signed export, the report plugin switched on, and two runs — one produced, one failed with its reason.](../assets/screens/en/project-reports.png)

### Who sees what

The section is shown to anybody who sees the **whole** project, its images included: a report and the
export describe the whole project, so they are built for nobody who sees only part of it. A reader who sees
part of the project is told so, and offered nothing.

| You are | You can |
|---|---|
| Any account that sees the whole project | read the plugins switched on for it and every run, and download a produced document |
| A write account (developer, security champion, administrator, CISO) or an auditor | also **request a report** and **download the export** |
| A security lead (platform governor, administrator, CISO) | also switch an approved plugin **on or off** for the project |

The platform governor acts on nothing a project holds: the two buttons stay visible to them, disabled, with
the reason. Each request and each export download is recorded in the audit log, and an export leaving the
platform is signalled to the SIEM.

### Requesting a report

Under **Report plugins switched on**, press **Request a report** beside the plugin. The run appears under
**Report runs**, *Waiting*, and the page follows it until it ends: it asks the server again every five
seconds while a run is waiting or running, and stops once none is. **One run of a plugin at a time**: the
button stays disabled while one is under way, and that run is the one to wait for.

A run ends in one of three states:

| State | What it means |
|---|---|
| **Produced** | The plugin wrote its document, the document is what its manifest declares, and its signed package is stored. |
| **Failed** | Work went wrong: the plugin exited with an error, ran past its timeout, wrote nothing or too much, or no executor took the run. The reason is shown in words, with the plugin's own message when it wrote one. Ask again once the cause is fixed. |
| **Refused** | The image had no verified signer, or the file it wrote is not what its manifest declares. **Refused is not a failure**, and it is shown in red rather than amber: it is how a tampered plugin, or one nobody vouched for, shows itself. Tell your administrators. |

When the request itself is refused, the page says why: the platform governor disabled the plugin, it has
no approved manifest, a run of it is already waiting or running, or this installation cannot run report
plugins at all — its built-in worker is switched off, and this version does not run them on agents.

**Provenance**, under each run, lists what it ran with: the manifest and image digests, the signer, the
export's SHA-256 and schema version, the document's and the package's SHA-256, and the signing key.

### Downloading a document

**Download** on a produced run saves its **package**, a zip named by the server,
`report-<run>-<plugin>.zip`, of three files:

- the document, as the plugin wrote it, once checked against the type its manifest declares;
- `<document>.sig`, its detached signature by the platform's key;
- `provenance.json`, a signed statement of which export of this project was given to which image, verified
  as built by which signer, at whose request, and the document's SHA-256.

A document is kept for the evidence window. Once that has passed, the page says the document is no longer
available; the run and its digests stay.

### Verifying a document

Verify the package against the instance's public key, obtained separately — never one handed to you with
the document. The commands are in the administration guide,
[the document, and how to verify it](../administration/report-plugins.md#the-document-and-how-to-verify-it),
and the **Reports** section links to them.

**What the signature means: provenance, not truth.** It says which export this installation gave which
image, at whose request, and that these are the bytes the image wrote. It does not say the document renders
the export faithfully: the export is kept with the run and the image is pinned, so anybody who doubts a
document can render the export again with the same image and compare.

**A withdrawn document is marked, and still downloadable.** When the platform governor withdraws a plugin's
manifest, every document it produced is marked **Withdrawn** on its run, with the date, who withdrew it and
the justification. Its download is still offered — it is the evidence of what was handed out — and after it
the page says that the signature still verifies but the installation no longer stands by the document.
Anybody holding a copy can ask whether the installation still stands by it
([how](../administration/report-plugins.md#does-the-installation-still-stand-by-a-document)).

### Switching a plugin on for a project

Security leads see a **Switch on** selector under the plugins, offering the approved plugins not yet on for
the project. **Switch off** beside a plugin stops new requests; its runs and documents stay. Registering,
approving and withdrawing plugins is under **Administration → Report plugins**
([how](../administration/report-plugins.md)).

## Branding

Exports and reports carry your instance name where `VECTISPIRE_BRAND_NAME` is set —
header, PDFs, SARIF, VEX and CSAF output. See
[Configuration](../reference/configuration.md).
