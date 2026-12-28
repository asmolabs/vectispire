# Control description

What Vectispire guarantees when it is relied on as a control, what it does not, and which requirements of
ISO/IEC 27001:2022, NIS2 and DORA it helps meet. Written for an auditor, a risk owner or a security
officer deciding how much weight its output can bear. *(Vectispire 2.0.0.)*

Every claim names the mechanism that backs it — a page of this guide, an API route, or a module of the
code under `vectispire-rust/` — so that it can be checked rather than believed. Where a claim depends on a
setting, the setting is named; where it does not hold, it is in [Known limits](#known-limits).

## The control in one paragraph

Vectispire runs five open-source analysers on the repositories and container images registered in it —
Syft (component inventory), Grype (known vulnerabilities), Gitleaks (secrets), Semgrep (code patterns) and
Checkov (infrastructure as code) — keeps what each found as issues, lets people triage them under
recorded and, by default, two-person decisions, and answers a CI pipeline's question *should this build
fail?* against a stored policy. Everything it decides is written to a hash-chained audit log, and what it
hands out — a scan's evidence, a project export, the compliance evidence bundle — is signed, so that it
can be [verified offline](auditors.md) without trusting the installation that produced it.

It is a **detective and preventive technical control** over known weaknesses in code, dependencies,
images and infrastructure definitions. It is not a vulnerability-management process by itself: who fixes
what, by when, and who may accept a risk are the organisation's, and Vectispire records them.

## Scope

| In scope | Out of scope |
|---|---|
| The repositories and images **registered** in the installation, scanned by the built-in worker or by agents | Anything not registered: the inventory of forges shows repositories never imported, but nothing is scanned until it is ([Scan coverage](scan-coverage.md#forges-repositories-never-imported)) |
| Known vulnerabilities in the components Syft identifies, secrets matching Gitleaks' rules, code matching the Semgrep rules installed, IaC misconfigurations Checkov knows | Running systems: no dynamic testing (DAST), no network scan, no runtime detection, no penetration test |
| Findings imported from other tools through declared SARIF sources and plugins | Judging those findings: they are kept as imported, and do not take part in the gate unless the policy says so (`include_plugins`, off by default) |
| The certified scope as declared in the settings, compared with what is held ([Certified scope](certified-scope.md)) | Proving that the declared count is right: it is copied from your scope document |

## What a green gate means — and does not

`POST /api/v1/gate` answers for one target with the **stored, versioned** policy that applies to it
(global, or overridden for the target); a request can make it stricter, never laxer
([CI policy gate](../integrations/ci-gate.md), `vectispire_domain::gate`). Every answer is kept in the
verdict register (`GET /api/v1/gate/verdicts`), refusals included — a refusal is the evidence that the
control runs.

**A green verdict means**: at the time of the request, the target's newest scan finished, and none of its
open issues breaks the policy in force — which the verdict names, with its version.

**A green verdict does not mean**:

- that the target has no vulnerability — only none the analysers found that the policy counts. A policy
  may count fixable issues only, a threshold above *low*, or leave triaged issues out;
- that every analyser ran on the last scan. The gate refuses a target whose scans never ran to their end
  (*a target nobody examined never passes*, `observation` rule), but one scanner failing inside an
  otherwise finished scan shows in [Scan coverage](scan-coverage.md), not in the verdict;
- that code quality was judged — quality findings never fail a build, by construction
  ([Code quality](quality.md));
- that the pipeline obeyed it. The gate answers; failing the build is the pipeline's job, and a pipeline
  that ignores the answer leaves only the register as evidence.

## Absent is not empty

An analyser that fails reports **nothing**, never an empty list: an empty list means *it ran and found
nothing* and resolves the backlog, an absent result leaves the backlog as it was and marks the step failed
(`vectispire_domain::scan_artifacts`, `vectispire_domain::scan_result`;
[A failed scan is not a clean scan](scans.md#a-failed-scan-is-not-a-clean-scan)). A scan whose every step
is absent is **failed**, not completed. The same rule runs through the reports: a control nobody scanned
reads *no data*, never *compliant* ([No data is not compliant](compliance.md#no-data-is-not-compliant)),
and coverage has three states per scanner — ran, failed, never ran
(`GET /api/v1/scan-coverage`, `vectispire_domain::scan_coverage`).

## Decisions taken by two people

**Four-eyes** is on unless the platform governor switches it off (`triage_four_eyes_required`, default
`true`, `vectispire_domain::triage`): the three statuses that take an issue out of the gate's way —
*not affected*, *will not fix — risk accepted*, *fixed* — are requested by one person and granted by
another, who may grant the status asked or none
([Four-eyes approval](../administration/four-eyes.md)). The approver must be independent of the requester:
an approval is refused when the requester created the approver's account, reset its password or changed its
role within the window (30 days unless set). The governor, who can switch the rule off, cannot triage at
all, so no role holds both halves. Switching it off lowers the NIS2 governance control of the compliance
view ([Platform settings cap some controls](compliance.md#platform-settings-cap-some-controls)) and is
audited.

**A risk acceptance always carries a review date**, and the exceptions register counts the lapsed ones and
those never reviewed since they were granted (`GET /api/v1/exceptions`, [Exceptions](exceptions.md)).

**Standing triage rules** decide future issues of one kind in one scope, until a review date at most a
year away; they go to approval exactly where the decision they repeat would, and a rule about secrets
always takes two people, whatever the setting. A rule never hides a finding: the issue is created and
settled *by standing rule #N*, counted and exported like any other, and revoking the rule reopens every
issue it settled ([Standing triage rules](issues.md#standing-triage-rules),
`vectispire_domain::triage_rules`).

## The audit chain and its anchoring

Every security-relevant action is written to an audit log in which each entry carries the hash of the one
before it (`vectispire_domain::audit`, [Audit log](../administration/audit-log.md)). The chain makes a
change or deletion in the middle **evident** — it does not prevent it. Two settings close what a chain
cannot see:

- **the mirror** (`VECTISPIRE_AUDIT_MIRROR`): every entry also appended as a JSON line outside the
  database, to a store you can append to but not edit;
- **anchoring** (`VECTISPIRE_AUDIT_TSA_URL`, `VECTISPIRE_AUDIT_TSA_CERT_FILE`): the chain's head sent
  every hour, when it moved, to an RFC 3161 time-stamping authority, whose signed token is kept
  (`vectispire_domain::audit_anchor`, `GET /api/v1/audit-log/anchors`). Deleting the newest entries, or
  rewriting the log whole, then contradicts a token signed by a third party.

Both are **off unless configured**. Without them, someone holding the database can rewrite the whole chain
and leave a valid one; the verification screen says how many copies the log has rather than implying more.

## Evidence an auditor can check without us

| Evidence | Route | Signed | Verified offline by |
|---|---|---|---|
| A scan's evidence package: commit or image digest scanned, each analyser's image digest, version, exit code, inputs, and its raw output | `GET /api/v1/scans/{id}/evidence` ([Exports](exports.md#scan-evidence)) | the manifest, which lists every raw file's SHA-256 | `vectispire-verify` |
| A project export | `GET /api/v1/projects/{id}/export` | yes | `vectispire-verify` |
| The compliance evidence bundle, carrying the audit log and its anchors | `GET /api/v1/compliance/evidence-bundle.zip` ([Compliance](compliance.md#the-evidence-bundle)) | the manifest and the main documents | `vectispire-verify`, anchors against the authority's certificate |
| The audit dossier of a period: exceptions with their two people, decisions, audit trail, coverage | `GET /api/v1/audit-log/dossier.zip` ([Audit log](../administration/audit-log.md#the-audit-dossier-of-a-period)) | the manifest, which lists every file's SHA-256 | `vectispire-verify`; the chain itself through the evidence bundle |
| The transparency dossier: what the installation runs, and the SBOMs of Vectispire's binaries | `GET /api/v1/transparency/dossier.zip` | the manifest, which lists every file's SHA-256 | `vectispire-verify` |

Signatures are by the installation's key, verified against the public key **fetched separately and pinned**
(`GET /api/v1/crypto/public-key.pub`; after a rotation, `GET /api/v1/crypto/public-keys`). The verifier
(`vectispire-rust/crates/vectispire-verify`) links no database driver and no network client; it is
attached to each release with a Sigstore signature ([Auditor's guide](auditors.md)). Tampering it must
catch — a byte changed, a file added or removed, an entry deleted or moved, an anchor that no longer
matches — is its test suite (`crates/vectispire-verify/tests/tampering.rs`).

Read access for an audit does not need screenshots: the **Auditor** role reads the estate and changes
nothing, the **Audit log reader** reads the audit log and nothing else
([Users and teams](../administration/users-and-teams.md)).

## The tool itself

| | Where |
|---|---|
| OWASP ASVS 5.0.0 level 2: every requirement with its status, mechanism and the test that fails without it | [ASVS level 2 register](../reference/asvs-register.md) |
| Signed images, their SBOM and build provenance, the signed binaries | [Auditor's guide — verifying Vectispire itself](auditors.md#verifying-vectispire-itself) |
| Automated dynamic scan (OWASP ZAP, passive and active, signed in) of the running control plane, and one account's session against another's targets | Nightly, `.github/workflows/zap-rust.yml`; accepted alerts with their reasons in `vectispire-rust/zap/accepted-alerts.txt` ([pipeline](https://github.com/asmolabs/vectispire/blob/main/docs/en/CI_RUST.md#dast-owasp-zap)) |
| Independent penetration test | **Not performed yet** for 2.0.0 — the automated scan above is not one: it finds what its rules look for, knows none of Vectispire's business rules and chains nothing |

## Known limits

**What the analysers do not see.** Vectispire finds what its five analysers find, and inherits their blind
spots:

- Grype matches the components Syft identifies against its vulnerability database: code copied into a
  repository, a statically linked library or a binary without package metadata is not identified, and a
  vulnerability not yet in the database is not matched. The database's build date is in each scan's
  evidence.
- Semgrep finds what the installed rules describe, in the languages they cover; the audit and
  low-confidence rules of the upstream catalogue are left out unless kept on purpose. Which languages the
  rules reach, and which ecosystems of the estate they do not, is `GET /api/v1/rule-sets/coverage`.
- Gitleaks matches patterns: it cannot tell a placeholder from a real key, nor find a secret no rule
  describes. A secret's value is never stored, so a reviewer cannot check it in Vectispire.
- Checkov reads infrastructure-as-code files, not the deployed infrastructure. Images are scanned by Syft
  and Grype only.
- **The precision of the results is not measured yet**: detection, misses and false positives on projects
  with known flaws are a planned addition, not a published figure.

**What the coverage reports cannot tell.** Syft and Grype record a failure under one step, so a failed
inventory counts against both; a scan from before the examined types were recorded (an old Vectispire 1
scan) proves nothing but its SBOM ([Scan coverage](scan-coverage.md#known-limits)). Nothing is scanned that
is not registered.

**What the verifier does not check.** No certificate revocation: a pinned key or time-stamping certificate
is trusted as pinned, the verifier making no network call. A bare audit log is not signed — it proves its
own consistency, not its origin. An anchor dates the chain's head, not each entry: entries written after
the last anchor are protected by the chain alone until the next one. A signature proves which installation
produced the bytes, **not that the analysers were right** ([Auditor's guide — limits](auditors.md#limits)).

**What rests on the installation's key.** Whoever holds the server's signing key can sign anything in the
installation's name; pinning the public key protects against a substituted document, not against the
installation itself. After a rotation, old documents verify under the key that signed them.

**What depends on configuration.** These change what the control proves, and are the operator's:

| Setting | Off or unset means |
|---|---|
| Four-eyes (`triage_four_eyes_required`) | one person settles a triage decision (standing rules about secrets still take two) |
| Audit mirror (`VECTISPIRE_AUDIT_MIRROR`) | the audit log has one copy, inside the database it records |
| Time-stamping authority (`VECTISPIRE_AUDIT_TSA_URL`) | deleting the newest entries, or rewriting the whole log, is not detectable offline |
| Encryption key (`ENCRYPTION_KEY`) | no credential can be stored (the routes that need one answer `encryption-key-missing`); the secrets controls are capped |
| Gate policy | the built-in default applies; the screen shows it beside what is stored |
| Certified scope's declared count | the gap between the scope and what is held is *not declared*, not zero |
| *Stale after* window of the coverage | 30 days; set it to your own scanning obligation (weekly, for DORA's RTS below) |

**What assumes a single instance.** Several control-plane instances share the database, the queue, the
audit chain and the anchors. But the sign-in throttles per address, the ceiling on refused credentials and
an API key's request budget are counted per process, so N instances admit N times the figure; and a
single sign-on callback must reach the instance that started it ([ASVS register](../reference/asvs-register.md),
V2.4.1).

**What comes from the clock.** Dates in the audit log, the scans and the verdicts are the server's clock.
Only an anchor's date is a third party's.

**What the tool is not.** Vectispire fixes nothing. A *fixed* status is a person's claim until the next
scan: a finding seen again reopens its issue and clears that status (`vectispire_domain::backlog`).

## Mapping to frameworks

The mapping says which requirement Vectispire **supports with evidence**, never that using it satisfies
the requirement: each of these also asks for policies, roles and decisions that are the organisation's.
The compliance view measures, for each of its six frameworks, a handful of technical controls from the same data
([Compliance](compliance.md)); this table is the reasoning behind them.

### ISO/IEC 27001:2022, Annex A

| Control | What Vectispire supports | Mechanism | Not covered |
|---|---|---|---|
| **A.8.8** Management of technical vulnerabilities | identifying known vulnerabilities in components and images, tracking each to a decision and a date, remediation times against SLAs, risk acceptance with review dates | Grype and Syft; [Issues and triage](issues.md); [Remediation times](remediation-delays.md); [Exceptions](exceptions.md) | vulnerabilities of running systems and of what is not registered; patching itself |
| **A.8.28** Secure coding | static analysis of code, secrets and IaC on every scan, a gate a pipeline applies before merge or release | Semgrep, Gitleaks, Checkov; [CI policy gate](../integrations/ci-gate.md) | code review by people, training, coding standards |
| **A.8.29** Security testing in development and acceptance | a stored, versioned acceptance criterion applied to each build, and the register of its answers | `POST /api/v1/gate`, `GET /api/v1/gate/verdicts` | functional and dynamic security testing |
| **A.8.25** Secure development life cycle | evidence that security checks run in the pipeline and are not bypassed by the project | the gate's stored policy, which a request cannot loosen | the rest of the life cycle |
| **A.8.9** Configuration management | misconfigurations in infrastructure-as-code definitions | Checkov | the configuration actually deployed |
| **A.5.21** Managing information security in the ICT supply chain | an SBOM of every target, licences against a policy, VEX documents for customers | [Inventory and licenses](inventory-and-licenses.md); [Compliance — exports](compliance.md#exports-and-signatures) | supplier assessment and contracts |
| **A.5.17** Authentication information | detecting credentials committed to repositories (the compliance catalogue files this control under A.5.15) | Gitleaks; standing rules on secrets always take two people | how credentials are issued, stored and rotated elsewhere |
| **A.8.15** Logging (Vectispire's own) | a tamper-evident, optionally anchored record of every decision taken in the tool | [Audit log](../administration/audit-log.md) | logging of the organisation's other systems |

Clause 6.1.3 d (statement of applicability) is supported by the
[Statement of applicability](statement-of-applicability.md) screen.

### NIS2 — Directive (EU) 2022/2555, article 21(2)

| Measure | What Vectispire supports | Mechanism |
|---|---|---|
| **(d)** supply chain security | the components of every target and their licences, VEX statements for what is shipped | SBOM, licence policy, VEX exports |
| **(e)** security in network and information systems acquisition, development and maintenance, including vulnerability handling | detection, triage under four-eyes, deadlines, exceptions with review dates | the whole issue life cycle; [Exceptions](exceptions.md) |
| **(f)** policies and procedures to assess the effectiveness of cybersecurity risk-management measures | evidence that the control ran and on what: coverage per scanner, the verdict register with its refusals, signed evidence | [Scan coverage](scan-coverage.md), `GET /api/v1/gate/verdicts`, [Auditor's guide](auditors.md) |

The other measures of article 21(2) — incident handling, business continuity, human-resources security,
cryptography policy, multi-factor authentication of the organisation's own systems — are not supported by
Vectispire's output.

### DORA — Regulation (EU) 2022/2554

| Article | What Vectispire supports | Mechanism |
|---|---|---|
| **Art. 8** Identification | an inventory of software components per repository and image, and the gap between the declared scope and what is held | SBOM; [Certified scope](certified-scope.md) |
| **Art. 9** Protection and prevention | known weaknesses found before release, and a gate that refuses the build | scanning and the gate |
| **Art. 24–25** Digital operational resilience testing | among the tests article 25 lists: vulnerability assessments and scans, open-source analyses and source code reviews (static); the record that they ran, per target and scanner | the five analysers; [Scan coverage](scan-coverage.md); evidence packages |
| **Art. 28** ICT third-party risk | the third-party components in every target, with their licences and known vulnerabilities | SBOM, licence policy, Grype |
| **Delegated Regulation (EU) 2024/1774, art. 10** Vulnerability and patch management | automated vulnerability scanning on a schedule, with the coverage report holding each target to the window you set (weekly where the regulation asks for it) | scheduled scans; *Stale after* in [Scan coverage](scan-coverage.md) |

Threat-led penetration testing (DORA art. 26–27) and the penetration tests article 25 lists are outside
what Vectispire does.

## Related

- [Auditor's guide: verifying offline](auditors.md)
- [ASVS level 2 register](../reference/asvs-register.md)
- [Compliance](compliance.md) · [Statement of applicability](statement-of-applicability.md) ·
  [Certified scope](certified-scope.md)
