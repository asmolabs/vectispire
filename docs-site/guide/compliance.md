# Compliance

Vectispire maps what the scans observe, and what the platform itself has switched on, onto a
handful of technical controls named after six frameworks, and packages the result as signed
evidence.

## What this is and is not

It is a mechanical evaluation of the controls Vectispire can observe: what is scanned, how
often, what was found, what was decided about it, who decided, and whether the record is
intact.

Each framework is represented by **four** technical controls — 24 in all. The frameworks are much
larger: Annex A of ISO/IEC 27001:2022 alone holds ninety-three controls, and Vectispire measures a few of its
technological ones. Most of what these frameworks require — governance, personnel, physical
security, supplier management — is nothing a scanner can see.

It is **not** a compliance verdict for your organisation. It prepares an assessment; it is not
one. Treat the export as evidence for the technical controls, filed alongside everything else.

| Framework | |
|---|---|
| **NIS 2** | EU network and information security directive |
| **DORA** | EU digital operational resilience, financial sector |
| **ISO/IEC 27001:2022** | Information security management |
| **PCI-DSS v4.0** | Payment card industry |
| **Cyber Resilience Act (EU CRA)** | Product security obligations |
| **SOC 2** | Trust services criteria — a SOC 2 report is an auditor's; Vectispire supplies evidence for it |

![Regulatory compliance and security posture: framework scores, MTTR, overdue findings, gate compliance rate and exports.](../assets/screens/en/compliance.png)

![OWASP Top 10:2021 coverage matrix: category posture, weekly heatmap and repository AI review report.](../assets/screens/en/owasp-coverage.png)

![Compliance progress: a nineteen-point fall attributed to a wider estate rather than to a regression, and a series marked not comparable.](../assets/screens/en/compliance-progress.png)

Each control is scored by its category — vulnerabilities, supply chain (the share of targets with
an SBOM), secrets, secure coding, infrastructure as code, gate governance, audit trail — so its
title names the requirement it relates to, not everything that requirement asks. `CRA-ART14-NOTIF`,
for instance, scores the open critical, CISA KEV-listed and overdue vulnerabilities an Article 14
notification would start from; it neither makes nor tracks the notification. The CRA codes name the provisions of Regulation (EU) 2024/2847 as adopted, whose Article 14 reporting
obligation applies since 11 September 2026; until the release after 0.11.2 they followed the 2022
proposal's numbering, and the upgrade rewrote stored declarations to the new codes. The formulas are in
the [compliance reference](https://github.com/asmolabs/vectispire/blob/main/docs/en/COMPLIANCE_AND_REGULATORY.md).
The same posture yields the same verdict, so a result can be reproduced.

## Platform settings cap some controls

A control resting on a capability of this instance is capped — score lowered, status at best
*partial* — while the capability is off, and the control's detail names the setting:

| When | Ceiling | Controls |
|---|---|---|
| No encryption key (`ENCRYPTION_KEY`) | 60 | the secrets controls of every framework |
| No audit mirror (`vectispire.audit.mirror-path`) | 70 | the audit controls: `DORA-ART16-INCIDENT`, `PCI-REQ-10.2`, `SOC2-CC7.2` |
| No identity provider (`VECTISPIRE_OIDC_ISSUER`) | 65 | the same audit controls |
| An identity provider, with local password sign-in still open (`VECTISPIRE_PASSWORD_LOGIN`) | 85 | the same audit controls |
| Four-eyes approval off (`triage_four_eyes_required`) | 75 | `NIS2-ART21-GOV` |

## No data is not compliant

A control scored on the absence of findings says nothing of a target nobody looked at. Until a target
has been scanned successfully, every control that reads the estate is **`NO_DATA`**, and so is every
framework — the audit trail's control, which reads this instance's own chain, is still measured and
shown. A `NO_DATA` score is zero and is no measurement: the screens show a dash, the matrix leaves the
framework's column empty, the PDF reads *NO DATA*, and the monthly progression records no month for a
framework with nothing measured.

Once part of the estate is observed, coverage caps every control scored on the absence of findings —
vulnerabilities, secrets, secure coding and IaC (ISO 27001 A.8.8, A.5.15, A.8.28, A.8.9, and their
counterparts in the other frameworks): a target never scanned successfully makes the control *non-compliant*, one
whose last successful scan is outside the freshness window makes it *partial* at best, and the detail says how many targets
the assessment covers. Ten targets with one scanned clean is not a clean estate; it is one clean target
and nine nobody looked at. A target counts as observed from its **last successful scan within the
freshness window** — whichever steps produced in it; the security checklists are where a step is
measured on its own. A scan that failed or has not finished after that success does not erase it: the
row stays measured, and the matrix says which scan it is measured on and that the latest attempt failed
or is still running. With no successful scan inside the window the target is not observed and its row
reads no data — a success from last year is not evidence of the code as it is.

## Per project and per solution

The same evaluation answers for one project or one [solution](../administration/solutions-and-projects.md):

```
GET /api/v1/projects/{id}/compliance
GET /api/v1/solutions/{id}/compliance
```

It is the estate's evaluation run over the targets filed in the project (or in the solution's
projects), and over nothing else: the same controls, the same coverage and freshness caps, **`NO_DATA`
when none of those targets was scanned** — however scanned the rest of the estate is — and a
per-target matrix holding only them. A clean project in an estate full of criticals reads compliant;
the estate does not. The response carries the estate summary's shape under `compliance` and, under
`scorecard`, the scope's scorecard over the same targets: graded by its weakest link — the lowest score
among those targets, each as its own card computes it, named in `weakestTarget` — with the risk points of
the scope's whole open backlog. The scorecard follows the same absence: grade `NO_DATA` and a `null`
score when none of the targets holds a completed scan, and a score capped at the scanned share when only
some do, with `totalTargets` and `observedTargets` beside it ([how the scorecard is computed](repositories.md#how-the-scorecard-grade-is-computed)).
The platform's own controls (encryption, the audit mirror, four-eyes, the sign-in policy) are the
deployment's and read the same in every scope.

**A project you see only in part is evaluated over the part you see**, and the response says so:
`partial` is true and `targetCount` says how many targets were counted. The verdict speaks for those
targets, never for the project as a whole. A project or solution you see nothing of is answered as one
that does not exist (`404`). Nothing of this is stored: it is computed for the read, like the estate's
summary, and the monthly progression stays the estate's.

**On screen**, a project's page shows its compliance and score, and **Compliance & score** on each
solution of the [Solutions & projects](../administration/solutions-and-projects.md#the-project-page)
tree opens the solution's: the scorecard, then the figures, matrix, frameworks and controls of the
estate page, drawn by the same component, with *Computed over N target(s)* above them and, on a
partial scope, a notice that they cover only what you see. A scope none of whose targets was scanned
reads *No data* throughout — the frameworks and the score alike show a dash. The score's dash is the
scorecard's own `NO_DATA`: the scorecard starts at a hundred and subtracts what it finds, and answered
100, A+, for a scope nobody had looked at until it learned to say it had nothing to grade.

## Exports and signatures

The compliance screen's **Exports and signatures** card gathers what an assessor takes away:

- **Export Audit Report (PDF)** — the executive report of the summary shown: the whole estate, or the target
  chosen in the scope selector above (`vectispire-compliance-report.pdf`, or `vectispire-compliance-repo-12.pdf`).
- **OpenVEX advisory**, **CSAF 2.0**, **CycloneDX VEX** — the estate's CVE issues you can see, with their triage,
  in each format (`vectispire-aggregate-openvex.json`, `-csaf.json`, `-cyclonedx-vex.json`).
- **Download the evidence bundle (ZIP)** — below; offered to the governance readers only.
- **Cosign key (.pub)** — the platform's active public key, `/api/v1/crypto/public-key.pub`. Anybody may fetch
  it, signed in or not, so it is a plain link.
- **Verify the signature** — a dialog: paste or read from files the signed document and its Base64 signature,
  and optionally a PEM public key. The server checks it (`POST /api/v1/crypto/verify`) and answers in one of
  **three** ways: *valid — signed by this platform's key*; *valid under the key you supplied*, which proves the
  document matches that key and **not** that this platform signed it; or *not valid*. The dialog also shows
  the equivalent `cosign` command, to check the same signature without Vectispire.

Every account but the audit reader is offered this card. A download is read with your session and offered to
save; a refusal is said in place ([Exports](exports.md#downloading-from-the-screens)).

## The evidence bundle

One click exports a **signed evidence bundle**:

```
GET /api/v1/compliance/evidence-bundle.zip
```

An integration key restricted to some targets receives the bundle for those targets: the audit trail
and the month-by-month progression describe the whole estate, so they are left out, and the
manifest's `withheld` list says so.

The signature is what makes the package worth more than a screenshot. It attests that this
bundle is the one Vectispire produced, unmodified — which is the question anyone reviewing
evidence after the fact actually has.

**Verify it against a key you obtained separately**, never the `00_vectispire_public_key.pub` the
bundle carries: whoever alters a bundle replaces that file too. Fetch the key from
`/api/v1/crypto/public-key.pub` or keep a copy pinned from before. The attestation inside is a DSSE
envelope signed over the specification's pre-authentication encoding, so `cosign verify-attestation`
and in-toto verifiers check it as they would any other.

**The whole bundle is verified in one command, offline**: `vectispire-verify` checks the manifest's
signature, every section, the detached signatures, then the audit log's chain (section 02) against its
anchors at a time-stamping authority (section 16, `16_audit_chain_anchors.json`) —
[Auditor's guide](auditors.md).

**Pin the predicate type, and read the counts in findings.** A scan's statement — in the bundle's
`04_attestations/`, or from `GET /api/v1/attestations/scans/{scanId}` — carries the predicate type
`https://vectispire.dev/attestation/v2`. Its `findings` counts **findings**, one per place a tool
reported: `critical` to `low` by severity, `kev` and `secrets` by kind, `total` every finding of the
scan, so `total` is never below any of the others. The `v1` predicate, served up to 0.11, counted
`total` in issues — one per fingerprint — beside severities counted in findings, and could read a
total below the sum of its own severities. v1 is no longer served beside v2: a verifier that pins
`…/attestation/v1` refuses the new statements, which is the point — change the type it pins and
read `total` as findings.

## Supporting records

Three other exports carry weight in the same conversation, all covered under
[Exports](exports.md):

- the **OpenVEX** document, built from your triage decisions;
- the **posture** report per target, written for a person;
- the **detection and triage history**, which is the document that answers "who knew what,
  when".

## Keeping the record intact

Compliance evidence is only as good as the log behind it. See
[Audit log](../administration/audit-log.md) for the hash chain, and for the mirror that
puts a second copy outside the database it watches.

## OWASP Top 10, 2021 edition {#owasp-edition}

The OWASP coverage page — the grid by rule, the weeks and the model's report, under
[Risk analysis](risk-analysis.md#attack-surface-and-owasp) — answers the **OWASP Top 10, 2021
edition**: `A01` to `A10` with the 2021 titles, in the interface, the API and the weekly record. 1.0
keeps that edition ([decision 0046](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0046-compliance-codes-for-1-0.md) §2):
the rule sets in use are tagged with it, and the audit questionnaires the page answers still ask about
it. The 2025 edition renumbers and reshapes the list, so a category of the 2021 edition does not map one to
one onto one of 2025; it will come in a later 1.x release **beside** the 2021 view, never in its place, so a
pipeline or a report matching on a category of the 2021 edition keeps working.

A rule tagged with the 2025 edition alone places no finding until then, and is not dropped in silence: the
rule sets screen counts it among the untagged rules, with that reason
([Semgrep rule sets](../administration/rule-sets.md#owasp-categories)).

## OWASP ASVS 5.0 (deterministic, per project) {#owasp-asvs-5}

Under **Compliance → OWASP ASVS 5.0** (`/asvs` and `/projects/:id/asvs`), Vectispire ships the official
**OWASP ASVS 5.0.0** catalogue in English and French (345 requirements: 70 at L1, 253 at L2, 345 at L3),
kept separate from **Checklist templates** (`/checklist-templates`, which tracks your organisation's own
guidelines).

For every project wholly visible to the caller (any other answers `404`), the assessment combines live
deterministic signals without AI:

- **Open, unsettled findings**: explicit `asvs` tags (Semgrep rules / SARIF) and a curated **CWE → ASVS 5.0**
  mapping, plus open secrets (`V13.3.1`) and critical/high CVEs (`V15.2.1`) → measured *Fail by findings* and
  a supported *Non-compliant* suggestion linked directly to the issues.
- **Imported JUnit suites**: a suite carrying an ASVS ID (`V8.2.2` or `V8_2_2`) measures *Pass by tests*
  (≥ 1 executed test, 0 failures) or *Fail by tests*.
- **Multi-repository applicability**: only when every repository in the project has a recorded SBOM and
  language census, absent technology blocks (V17 WebRTC, V10 OAuth/OIDC, V4.3 GraphQL, V4.4 WebSocket,
  V3 web frontend) suggest *Not applicable* (**never one-click** — human justification is mandatory).
- **Code pointers**: per-chapter source excerpts (`asvs_excerpts`) and unauthenticated endpoints from static
  API discovery (`api_discovery`) are shown under each chapter to guide human review.
- **Divergence & exports**: declaring a requirement *Compliant* while contradicting open findings or failing
  tests exist raises a **Contradicted** badge. The project report exports as **CSV** (formula-injection
  neutralised) and **JSON** (`/api/v1/projects/{id}/asvs/export.csv` and `.json`).
