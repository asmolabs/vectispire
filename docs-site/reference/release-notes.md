# Release notes

## How a removal is announced {#deprecations}

From 1.0, `/api/v1` changes only by addition: a release may add routes, optional request fields,
response fields and enum values, and never removes or renames one, narrows what a request accepts, or
changes what a field means ([decision 0043](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0043-what-1-0-promises.md) §1).
A removal takes three steps:

1. **Deprecated in the contract.** The operation or field is marked `deprecated` in `openapi.json`, and
   keeps working.
2. **Named in these notes**, in the release that deprecates it, with its replacement, under a
   *Deprecated* heading.
3. **Removed two minor releases later** — deprecated in 1.2, gone in 1.4 — and named again in the
   notes of the release that removes it.

A change that cannot be made this way goes to `/api/v2`. CI compares each pull request's contract with
the last release's and fails on a change that breaks a client, unless the removal is listed with its
reason in `ci/openapi/accepted-breaks.txt`. The rule covers the interface's own
calls: they use the same API. Before 1.0 a minor may still break, and says so under *Before you
upgrade*.

## 1.0.0-rc.4 — 2026-12-12

What follows is against 1.0.0-rc.3.

### Before you upgrade {#before-you-upgrade-100-rc4}

- **One migration.** V106 creates `t_triage_rule` and adds a nullable `triage_rule_id` to `t_issue` and a
  nullable `rule_id` to `t_issue_triage_event`, each with its foreign key. It rewrites no row.
- **The agent contract is unchanged**: an rc.3 agent is served as before.

### Changes an integration can see {#changes-an-integration-can-see-100-rc4}

All additive.

- **`/api/v1/triage-rules`**: list (`?state=`), propose, read, `/{id}/matches`, and `approve`, `refuse`,
  `retire`, `revoke`. Signed-in accounts only; an API key cannot propose a rule.
- **An issue carries `triageRuleId`**, null unless a standing rule settled it; a history decision carries
  `ruleId` and the origin `rule`, and the history CSV ends with a `decision_rule_id` column.
- **The exceptions register** gives each entry a `rule_id`, and its first page a `rules` list.
- **Two SIEM events**: `VECTI-SEC-042` when a standing rule becomes active, `VECTI-SEC-043` when one is
  retired or revoked. Seven audit operations `TRIAGE_RULE_*`.
- **SARIF**: an issue a rule settled says so in its suppression, with the rule and its approver.
- **`GET /api/v1/build`**: the running build's `version` and the full `commit` it was built from, for any
  signed-in account and never anonymously. `META-INF/build-info.properties` carries `build.commit`.

### New {#new-100-rc4}

- **Standing triage rules** ([Issues and triage](../guide/issues.md#standing-triage-rules),
  [decision 0050](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0050-a-standing-triage-rule-decides-new-issues-it-never-hides-a-finding.md)).
  A decision made once for a repository or a project — a type, an identifier, a path pattern, a status and
  its justification, until a review date — settles every matching issue a scan creates. It never filters a
  finding: the issue is created, settled and recorded as *by standing rule #N*. A rule is approved like the
  decision it repeats, and one about secrets names an exact rule id and a directory, lasts 90 days at most
  and always takes two people. Revoking a rule sends its issues back to review; retiring it leaves them
  settled. Issues that already exist are left to a bulk triage, from the backlog the rule's page links to.
  Rule reviews and a solution scope come in a later minor.
- **The footer names the build**: the version and the first twelve characters of the commit, the full
  commit in its tooltip. The version alone does not tell two builds apart — every build of `develop` after
  a tag states that tag's version. An image built from a Dockerfile, whose context carries no `.git`, shows
  the version alone.
- **Image targets on the Kubernetes executor** ([Installation](../getting-started/installation.md#agents-without-docker),
  decision 0045 §8). An agent running scanners as pods now scans images too: crane, pinned, copies the image for
  the platform asked in a pod of its own, online, with `agents.kubernetes.registryCredentials`' entry for its
  registry, and the cataloguer and the matcher read the archive offline. An archive of another platform fails the
  step rather than being scanned. Such an agent now announces image targets, so the control plane hands it image
  scans it used to keep for a Docker agent. `VECTISPIRE_KUBERNETES_COPY_IMAGE` names a mirror of the copy image.
- **OWASP ASVS 5.0.0 as three checklist workbooks**, one per level (L1 70 requirements, L2 253, L3 345)
  ([Checklist templates](../administration/checklist-templates.md#owasp-asvs),
  [decision 0051](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0051-asvs-is-a-checklist-template-a-model-suggests-a-person-answers.md) §1).
  Generated from OWASP's CSV, pinned by its digest, and attached to each release beside `SHA256SUMS`; they import
  through the existing checklist importer. Distributed under CC BY-SA 4.0, as an adaptation of ASVS.

### Fixed {#fixed-100-rc4}

- **A user's authorized projects can be picked again.** In the *Visibility* dialog of the users screen, and in a
  team's, the list opened inside the dialog and was clipped to a strip nobody could tick; it now opens over the
  page. Seven other drop-downs in dialogs (agents, API keys, gate policies, repositories) had the same fault.
- **An agent replaces a copy of the matcher's database the matcher can no longer read.** The hourly check asked
  only whether a newer database was published, never whether the copy on disk still read: a copy whose checksum no
  longer matched passed as current, one cut short as stale and kept through every failed download, and every
  dependency step failed on it until the next database was published or the cache was deleted by hand. The copy is
  now read back offline first; refused, it is replaced by a download, and while none can be had the step fails
  rather than matching against it.
- **An image is scanned for the platform asked, and only that one.** The export pulled the image for its platform
  and saved it with none: on the containerd image store (Docker Desktop, Docker Engine 29's default) an arm64 host
  failed the step for a multi-architecture image, or scanned its arm64 variant in silence. The save now names the
  platform, and whatever the daemon the archive is checked: an image of another platform, or an archive that cannot
  be read, fails the step rather than being scanned. A platform that is not `os/architecture[/variant]` is refused
  before the pull.

## 1.0.0-rc.3 — 2026-12-02

What follows is against 1.0.0-rc.2.

### Before you upgrade {#before-you-upgrade-100-rc3}

- **Three migrations.** V103 adds three nullable columns to `t_forge_repository`, the branch reading of each
  discovered repository; V104 drops the unique key that allowed one import link per forge repository, so that a
  repository can be imported on several branches; V105 creates `t_scan_evidence` and adds three columns to `t_scan`
  (`scanned_commit`, `scanned_image_digest`, `evidence_reported`, the last `false` on existing rows). None rewrites a row.
- **Upgrade the agents after the control plane, as always.** An rc.2 agent is still served and reports no
  provenance: its scans say so, and their evidence bundle carries the SBOM alone.
- **A change review naming no branch now reads the branch the target scans**, and the forge's default branch only
  for a target that names none. A target added by hand is cloned on `main` when no branch was typed, so its
  reading moves to `main` too — what is scanned.
- **An import from the upstream rule catalogue now leaves out its `audit` and `LOW`-confidence rules**, rule by
  rule. A set already stored is unchanged; the next import is smaller, and activating it is guarded by the count of
  the open issues its missing rules would close. Tick the new boxes to keep them.

### Changes an integration can see {#changes-an-integration-can-see-100-rc3}

- **The import takes `branches`** (`default` and tracked names), and its preview and result say per branch what
  was created or skipped: `ForgeImportedTarget.branch`, `ForgeSkippedImport.branch`, and the skip reasons
  `branch_absent` and `branch_unknown`.
- **The import takes `schedule`** (`default`, `daily`, `weekly`, `monthly`), and its preview reports
  `scheduleIntervalMinutes`, null for the installation default.
- **The selection filters on `branches`** (any of the names); `unjudged` may count `branch`.
- **A discovered repository carries `trackedBranches`** (null when the forge did not say), a candidate
  `importedTargets`, and the candidates page the configured `trackedBranches`.
- **`POST /api/v1/rule-sets/catalogue` takes `includeAuditRules` and `includeLowConfidenceRules`**, `false` when
  absent, and the preview answers `auditRules` and `lowConfidenceRules`, rules counted by language
  ([rule sets](../administration/rule-sets.md#from-the-upstream-catalogue)).
- **A checklist line carries `profiles`**, the profiles its contact cell names by the contacts route's keys (`PO`,
  `ARCH`; none for `AUTO`), and **a contact carries `mine`**, whether its linked account is the caller's.

### New {#new-100-rc3}

- **One target per branch from a forge import.** Discovery reads which of `main`, `master` and `develop` each
  repository has (`VECTISPIRE_FORGES_DISCOVERY_TRACKEDBRANCHES` names others), the selection shows and filters
  them, and the import makes a target on each branch chosen — `acme/api` and `acme/api (develop)`, each with its
  own findings. See [Forge connections](../administration/forge-connections.md#selecting-and-importing).
- **Fewer false positives from the rule catalogue.** Its `audit` rules flag a construct to review rather than a
  confirmed flaw, and its `LOW`-confidence rules a match their authors call often wrong: 1,059 of its 2,007 rules at
  `f1d2b562b414`. The import leaves them out by default, cutting a file at its rules and keeping the others, with
  no rule renamed; a rule that declares neither is kept. See
  [Rule sets](../administration/rule-sets.md#from-the-upstream-catalogue).
- **A checklist's lines filter by whom they are asked of.** Choose one or more profiles of the contact column —
  *PO*, *BA*, *Arch* — or **My lines**, the profiles linked to your account on the Contacts card, and tick
  **Still to fill in only**. The header and the submission still weigh every line. See
  [Security checklists](../guide/security-checklists.md#filtering-the-lines).
- **A repository's latest SBOM from its card.** **SBOM** on a repository's card names the scan the documents
  come from and saves its Syft SBOM or its CycloneDX document with VEX — the CLI's choice of scan, no new route.
  See [Exports](../guide/exports.md#sbom).
- **Each scan keeps how it was made, and what its scanners said.** A **Provenance** card on the scan's page
  names each scanner's image digest, version, start, end and exit code, Grype's database, Semgrep's rule set,
  the Gitleaks configuration and the commit scanned; **Download evidence** saves a zip signed by the platform's
  key with the raw JSON of Syft, Grype, Semgrep, Gitleaks and Checkov — secret values removed on the agent
  before they leave it. For write accounts and auditors; audited and sent to the SIEM as `VECTI-SEC-041`. See
  [Scan evidence](../guide/exports.md#scan-evidence) and
  [decision 0049](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0049-each-scan-keeps-its-evidence.md).

- **A forge import chooses its targets' schedule**: the installation default, daily, weekly or monthly (every
  30 days), one choice for the whole import. Each target counts its interval from its own first scan, or from
  its slot spread over the first interval when none is queued, so an import's targets do not come due together.
  See [Forge connections](../administration/forge-connections.md#selecting-and-importing).

### Fixed {#fixed-100-rc3}

- **The control plane runs Tomcat 11.0.29**, not the 11.0.27 Spring Boot 4.1 manages: eight high or critical
  advisories published against 11.0.27 (CVE-2026-106012, -116561, -116600, -116830, -117517, -118028, -118233,
  -118436) are fixed there.
- **The header shows the instance's name with its own case**: `CloudSecElection`, no longer `CLOUDSECELECTION`.
- **A checklist line answered automatically no longer reads *Declared, not measured* once its measurement
  lapses.** The badge is dated (*Automatic — measured by Vectispire on …, no data since*) and the measurement
  reads *Measured before, no data now*. The line's labels keep their space: *Answer: No*, *Evidence: none
  attached*, and *Measured by* before its rule.

## 1.0.0-rc.2 — 2026-11-12

What follows is against 1.0.0-rc.1.

### Before you upgrade {#before-you-upgrade-100-rc2}

- **One migration, V102**, adds `t_user.scim_managed`, false for every existing account. An account the
  SCIM directory provisioned before this release is marked by the directory's next write to it; until
  then an administrator can still change its address, and the directory overwrites it then, as it always
  did.

### Changes an integration can see {#changes-an-integration-can-see-100-rc2}

- **`PATCH /api/v1/users/{id}` takes `email`**, optional: absent or `null` leaves the address, blank
  clears it. `409` with the code `managed-by-directory` refuses a change on an account the SCIM directory
  writes.
- **The account list carries `scimManaged`** on each account.
- **`POST /api/v1/users` checks `email`** as the change does: an address that does not read as one, or
  that another account holds, is a `400` with the reason. A malformed one was stored; a taken one was a
  `500`.

### New {#new-100-rc2}

- **An administrator sets, changes or clears an account's e-mail address** — the address a checklist's
  contact reminders are mailed to — from the envelope button on the account's row, and types it in the
  creation form. Until now it was written only at a creation through the API, by the directory or by
  single sign-on, so an account made on the **Users** screen could never receive a reminder. An account
  the directory writes shows its address read-only. The change is recorded as `USER_UPDATED` without the
  address. See [Users and teams](../administration/users-and-teams.md#the-e-mail-address).

### Fixed {#fixed-100-rc2}

- **An open drop-down list stays open when the browser zooms.** Zooming in (Cmd+ / Ctrl+) is a resize of
  the window, and every list, multiple choice and date picker closed on one, in every browser: opening a
  list and zooming in to read it lost it. It now moves with its field and stays open; Escape and a click
  outside still close it. The selected value was never affected.
- **A release candidate is published as a pre-release on GitHub**, whatever its major; 1.0.0-rc.1 had to be
  marked by hand.

## 1.0.0-rc.1 — 2026-11-09

The release before 1.0, and a trial of it: what 1.0 will promise
([decision 0043](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0043-what-1-0-promises.md))
is in place, so it can be run before it is frozen. **MySQL is the one supported database**, an agent one
minor behind keeps working, the API contracts §6 named are put right now rather than two minors after an
announcement, and a full security review of `develop` is closed — every finding fixed or documented as a
residual risk. Several of those fixes refuse something 0.11.2 accepted, so read *Before you upgrade* in
full: an installation with SCIM enabled and a short token does not start until the token is replaced.
It also carries the first lots of
[decision 0040](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0040-integrations-are-switched-on-not-installed.md):
the platform governor switches the forges, the SIEM transports and the trackers on or off, on a screen of
its own, *Administration → Integrations*, and the forms stop offering what is switched off.
What follows is against 0.11.2.

### Before you upgrade {#before-you-upgrade-100-rc1}

- **1.0.0-rc.1 is the release candidate 1.0 is measured against.** Every promise of decision 0043 is in
  place in it; 1.0.0 follows once it has run in real use with no unplanned break. What breaks in it is a
  defect to report, not a change to expect.

**Database and deployment**

- **MySQL 8.4 LTS or 9.x is the one supported database.** PostgreSQL is no longer tested and is outside
  what 1.0 promises (decision 0043 §3, amended); its code and migrations stay, so it can come back as a
  matter of checks. The campaign now runs every release on the oldest and the newest supported MySQL,
  8.4 and 9.4. An installation on PostgreSQL still starts on it, unsupported: plan the move to MySQL
  before 1.0.
- **Seven migrations, V92 to V98**, applied at the first start. V92 rewrites the stored CRA control codes
  (below); V93 adds a column to the accounts table; V94 creates the integrations' registry,
  `t_integration`, and seeds the seventeen integrations of today enabled, so the upgrade changes nothing
  until a governor acts; V95 adds the ticket sweep's claim, two nullable columns on `t_issue`. V96 to V98
  are the load test's fixes (*Performance*, below): V96 adds a generated column and an index to the
  component inventory, V97 an index to the scans, V98 a generated column to the scans. **V96 and V98
  rebuild their table**, which reads each row once: on the load test's estate — a million component rows,
  900 scans holding 300 MB of SBOMs — the three took 10 s together on MySQL 9.4; plan for longer on a
  larger inventory, before the control plane answers. **Back up the database first**: going back to 0.11.2
  means restoring that backup.
- **One control-plane instance is what is supported**
  ([installation](../getting-started/installation.md#one-instance)). The maintenance tasks, the audit
  chain's lock and the outbox have each been tested between two sessions or threads, never between two
  running applications. A deployment running a second replica goes back to one.

**Accounts, single sign-on and SCIM**

- **With SCIM enabled, the SCIM token must be at least 32 characters**, given inline
  (`vectispire.scim.token`) or through `VECTISPIRE_SCIM_TOKEN_FILE`. **A shorter one stops the start.**
  Generate a longer token, set it in the identity provider and in Vectispire, then upgrade.
- **`/scim` accepts the SCIM token and nothing else.** An administrator's session now gets 403 there, as
  an API key already did, and an installation with SCIM disabled accepts nothing on it. A script that
  drove `/scim` with an administrator's session uses the token instead. Provisioning audit entries name
  `SCIM provisioning` as their actor and the account (or the team) as their resource; they used to name
  the changed account as the actor. A SIEM rule or an audit query matching on the actor of those entries
  follows ([single sign-on](../administration/sso.md#provisioning-from-the-directory-scim)).
- **Enabling a second factor asks for the account's password.** `POST /api/v1/auth/mfa/enable` requires
  the current `password` beside `secret` and `code`: without it 400, wrong 401. A wrong password spends
  the account's sign-in budget and is audited, as at a password change. The interface asks for it; a
  client of its own sends it. The contract marks the field optional, so the CI comparison does not flag
  it — this note is the notice.
- **An administrator can reset another account's second factor**: `DELETE /api/v1/users/{id}/second-factor`,
  on the **Users** screen behind a confirmation. It closes that account's sessions and is audited; never
  one's own, and a superuser's by a superuser only. Until now an owner who lost their codes could only be
  recovered through the database ([users and teams](../administration/users-and-teams.md)).
- **`vectispire.oidc.link-by-claim`** (`VECTISPIRE_OIDC_LINK_BY_CLAIM`, **default `true`**, so nothing
  changes unless you set it) decides whether an account is linked on its first sign-on by its username at
  all. Turn it off for a realm whose users can choose or edit their username: an identity then signs in
  only to an account SCIM bound to its subject. **Vectispire warns at every start** when it is on together
  with `VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS` — read that warning as a question about your realm
  ([configuration](configuration.md)).
- **An account the directory lowered out of a privileged role is bound to no subject**, by SCIM or by a
  sign-on claim, until an administrator sets its role on the **Users** screen (V93 records the lowering).
  Lowering stays the directory's to do at once; only the binding waits.

**Settings**

- **The Ollama URL (`ai_review_ollama_url`) is an administrator's setting**, like the OpenAI URL: it
  receives the open findings of every reported repository. A security lead still chooses the provider and
  the model, and the connection test calls only the endpoint an administrator set — its answer names that
  endpoint to an administrator only.
- **A model base URL is an API root**: one carrying a query (`?`) or a fragment (`#`) is refused at save
  (`PUT /api/v1/settings` answers 400) and again before each call, since a stored value may predate the
  check. Check both model URLs before upgrading if either carries one.
- **A secret administrator-only setting** (the tracker's address, its pinned CA) sent by anyone else is
  refused **whatever it holds**, even the stored value. The settings screen sends only the fields that
  changed; a script that saves every field back as a non-administrator leaves those out
  ([settings](../administration/settings.md)).

**Integrations**

- **A GitHub or GitLab webhook event reaches only its own repository's issue.** It matches the findings
  whose stored ticket URL is the event's issue URL or, for a ticket attached by hand without a URL, those
  of the repository configured as the tracker project. Before, an event about issue 12 of any repository
  moved every finding whose ticket was 12. Such a hand-attached reference now syncs only when the tracker
  provider and project are configured. Jira and ServiceNow references carry their namespace and match as
  before ([ticketing](../integrations/ticketing.md#inbound-webhook)).
- **An issue no longer carries `reachability` or `reachableSymbols`.** Deprecated in 0.11.0, they read
  `UNKNOWN` and null on every issue since nothing computes reachability. They leave every response that
  carries an issue: `GET /api/v1/issues`, `GET /api/v1/issues/{id}`, `POST /api/v1/issues/triage`,
  `POST /api/v1/issues/{id}/triage` and `PUT /api/v1/issues/{id}/ticket`. A client that read them reads
  nothing in their place; no field replaces them. The columns stay in the database, unread. The removals
  are listed in `ci/openapi/accepted-breaks.txt`.
- **A scan's attestation carries predicate `https://vectispire.dev/attestation/v2`**, from
  `GET /api/v1/attestations/scans/{scanId}` and in the evidence bundle's `04_attestations/`. Its
  `findings.total` is every finding of the scan, the unit its severities already counted; v1 put the
  scan's issue count there, which could read below the sum of the severities. The field names are
  unchanged. **v1 is not served beside it**: a verifier pinning `…/attestation/v1` refuses the new
  statements until it pins v2 ([compliance](../guide/compliance.md#the-evidence-bundle)).
- **The CRA's control codes follow Regulation (EU) 2024/2847 as adopted** (decision 0046). They named
  the 2022 proposal's articles while their titles cited the adopted text:

  | Until 0.11.2 | From this release |
  |---|---|
  | `CRA-ART11-NOTIF` | `CRA-ART14-NOTIF` |
  | `CRA-ART10-SBOM` | `CRA-ANNEX1-SBOM` |
  | `CRA-ART10-LIFECYCLE` | `CRA-ART13-LIFECYCLE` |
  | `CRA-ART10-VULN` | `CRA-ANNEX1-VULN` |

  They change wherever a control is named: the compliance and statement-of-applicability responses, the
  declaration route `PUT /api/v1/compliance/soa/EU_CRA/{controlId}`, the PDF report and the
  evidence bundle. A pipeline or a template matching on one of the old codes matches the new one instead.
  Migration V92 rewrites the declarations already stored; audit-log entries written before the upgrade
  keep the code they recorded. Titles, scores and the other frameworks' codes are unchanged.
- **Every problem document carries a `code`** beside its `detail`: a stable token such as
  `not-found`, `no-such-route`, `invalid-request` or `rate-limited`, and for a conflict naming its
  cause, the cause itself. A pipeline branches on it instead of matching English
  ([API errors](errors.md#the-codes)). Additive: nothing else in a refusal changes. The gate's
  verdict already named each violation's `rule`.
- **A scan plugin's manifest states its format**, `schema_version` (`MAJOR.MINOR`, `1.0` today), on the
  model of the report plugins' export. Optional: a manifest without it is read as `1.0`, and registered,
  stored and run as before under the same digest; `GET /api/v1/plugins` now returns it on every
  manifest. A manifest of another major is refused, and so is one of a later minor than the control plane
  knows at registration ([plugins](../administration/plugins.md#the-manifests-version)). The previous
  release's agent runs every `1.x` manifest unchanged.

**Encryption key**

- **The record of published signing keys is sealed under `ENCRYPTION_KEY`.** Every key in it verifies as
  Vectispire's, so a key in it must be one this installation recorded: a record that is not sealed for
  its row publishes nothing and verifies nothing but the active key. Rotating `ENCRYPTION_KEY` re-seals
  it at the next start (`/actuator/encryption` counts it as *Published document signing keys*); losing
  `ENCRYPTION_KEY` now loses it too, until the key is restored. Upgrading from 0.11.2 changes nothing
  visible: 0.11.2 kept no record. Only an installation that ran a build of `develop` and rotated its
  signing key there finds its retired keys unpublished, and a warning at start naming them: see
  [rotation](https://github.com/asmolabs/vectispire/blob/main/docs/en/KEY_ROTATION.md#what-happens-to-the-documents-signed-before)
  for `VECTISPIRE_SIGNING_ADOPT_UNSEALED_KEYS`.
- **The control plane does not start on an `ENCRYPTION_KEY` anyone could compute**: a template's
  placeholder (`CHANGE_ME`, `change-me`… in any case) or a passphrase shorter than 20 characters. The
  composition's `.env.example` shipped `CHANGE_ME` there, and Compose's `:?` refuses only an empty value;
  the template now leaves its four secrets empty. A 32-byte base64 key and a passphrase of 20 characters
  or more start as before. **If yours is refused, rotate rather than replace it**: the refused value goes
  into `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`, which is not checked, beside a key from
  `openssl rand -base64 32` ([rotating `ENCRYPTION_KEY`](../administration/maintenance.md#rotating-the-encryption-key)).
  Replacing it outright leaves every secret it sealed unreadable.
- **A key rotation is finished when `/actuator/encryption` says so**, not when SSH keys, clone tokens and
  forge connections show no row on the old key. Under 0.11.2 the document signing key, the second factors
  and the SIEM's authorization header stayed on the old key, and removing it refused every enrolled second
  factor and stopped every signature. The signing key now re-seals itself at start and a second factor at
  its owner's next check; the report, an administrator's session only, lists the twelve sealed stores and
  answers `"rotationFinished": true` once nothing depends on a previous key. Every start logs the stores
  that still do. **If a rotation is in progress, keep the previous key until that report says it is
  finished** — the integration secrets move when they are set again
  ([rotation and purge](../administration/maintenance.md)).

**Agents, images and dependencies**

- **An agent one minor behind is served** (decision 0043 §2): this control plane hands work to a 0.11
  agent. Upgrade the control plane first, then the agents at your own pace; the reverse order is not
  supported. An agent outside the served range is refused at its `hello` with a 409 naming the range and
  the side to upgrade ([agents](../administration/agents.md#upgrading-the-control-plane-first)).
- **The composition's third-party images move**, each still by tag and index digest: MySQL 8.4.11 → 8.4.13
  (same LTS line, same data volume), the Docker socket proxy 0.3.0 → 0.5.0 (HAProxy 3 underneath), and
  the `sso` profile's Keycloak 26.0.8 → 26.8.1, off a line Keycloak no longer patches. The example realm
  imports unchanged on 26.8.1. The chart's Docker-in-Docker moves 29.8.2 → 29.9.2.
- **What the socket proxy lets through, stated exactly.** `CONTAINERS: 1`, which scans need to create,
  start, read and remove their containers, admits every `/containers/…` route, since the proxy matches
  it as a prefix: stop, kill, pause and unpause included, as under 0.3.0. 0.5.0's `ALLOW_PAUSE` and
  `ALLOW_UNPAUSE` can only open those paths, never close them. `EVENTS`, the one section the image opens
  by default, is now set to `0` in `docker-compose.yml` for both proxies — nothing in Vectispire reads
  the daemon's event stream. A composition of your own should name it too.
- **The images are rebuilt on refreshed bases.** The control plane's and the agent's Java base
  (`eclipse-temurin:25-jre-alpine`) moves to its tag's current digest, which carries the operating
  system's OpenSSL and expat fixes; the demonstration report plugin's distroless base likewise. Inside,
  Spring Boot 4.1.1 → 4.1.2, Spring Modulith 2.1.2, springdoc 3.2.0, MySQL Connector/J 26.10.0,
  Jackson 2.22.4 and 3.1.8, Apache HttpClient 5.6.5 and Guava 33.7.2; the interface moves to Angular
  22.2.3 and Chart.js 4.6.1. No setting changes with them.

**Releases from now on**

- **A patch release never changes the schema** ([decision 0047](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0047-patch-releases-carry-no-migration.md)):
  `x.y.z` runs on `x.y.0`'s database as it is, and the release workflow refuses a patch tag that carries a
  migration. A fix that needs one ships in the next minor.
- **Supported lines have end dates**, in [`SECURITY.md`](https://github.com/asmolabs/vectispire/blob/main/SECURITY.md#supported-versions):
  the latest minor receives every fix, the previous one security fixes for three months after its
  successor. How a removal from the API is announced is written at the top of this page.

### Changes an integration can see {#changes-an-integration-can-see-100-rc1}

- **A route that checks a password or an API key may answer `503` `unavailable` with `Retry-After`**
  and `retryAfterSeconds` when too many passwords are being checked at once — `POST /api/v1/auth/login`
  first among them (additive). Retry after the delay; nothing was compared, and the attempt counts against
  no budget.
- **SCIM: an `externalId` another account holds is a 409 `uniqueness`**, on `POST /scim/v2/Users` and on a
  `PUT` that binds an unbound account, with nothing written — what a directory reads as "already
  provisioned". It used to be a 500. A group `PATCH` member whose `value` is an object or an array names
  nobody and is skipped, like an unknown member, instead of a 500.
- **`GET /api/v1/users` answers `mfaEnabled`** on each account (additive).
- **Agents: what each worker's executors can run** (additive). The `hello` takes an optional `executors`
  list, and `PUT /api/v1/agent/executors` reports a change; an agent that sends neither claims as before.
  `GET /api/v1/admin/agents` answers `executors` and `executorsReportedAt` on each agent (absent: never
  reported), `/activity` answers `executorAvailable` on each waiting scan, and `GET
  /api/v1/admin/agents/built-in-worker` answers this instance's built-in worker.
- **A tracker status update that triages nothing is audited under `<PROVIDER>_webhook`**, like a triage
  through the webhook; the name the tracker claims is kept in the description, bounded to 200 characters.
- **A SIEM endpoint is checked as it is entered.** A webhook port outside 1–65535 is refused (it never
  delivered), a syslog host of digits and dots must be an IPv4 address, and a pasted CA bundle with a
  damaged certificate is refused naming the line, where only its first certificate used to be pinned —
  at the SIEM, forge connection and tracker CA fields. A bundle already stored is read as it was
  accepted, so a working connection does not stop.
- **The agent's `hello` refusal** names the served contract range and which side to upgrade.
- **`GET /api/v1/crypto/public-keys` and `GET /api/v1/crypto/public-keys/{keyId}.pub`**, open to anybody
  like `public-key.pub`: every key the instance has signed with. `POST /api/v1/crypto/verify` answers
  `keyStatus` (`ACTIVE`, `RETIRED`, `REVOKED`), and accepts a signature by a retired key — it used to say
  that a document signed before a key change did not match (additive).
- **Twenty-two more list routes page on request**, by the rule every inventory list has used since
  0.11.1: `limit` 1 to 500 (400 beyond, never a silent clamp), and `offset` zero or a multiple of `limit`,
  read only together with a `limit`. **A request without them gets what it got before**: the whole list,
  or for the histories already capped — forge discoveries, and SARIF, coverage, test-report and build-SBOM
  imports — the latest fifty, now with pages reaching the older ones. They include team members and
  targets, an account's targets, Git tokens, SSH keys, an issue's tickets, plugins and report plugins,
  SARIF sources, forge connections, checklist templates and a project's checklists; the REST reference
  lists them. Additive: optional query parameters only.
- **The triage history says what a queued request asked for.** A decision that queued a settling status
  for a second person (`toStatus` `pending_approval`) carries `requestedStatus` — `not_affected`,
  `will_not_fix` or `fixed` — in `GET /api/v1/history/repositories/{id}` and in `decisions[]` of
  `GET /api/v1/issues/{id}`; null on every other entry, and on a request queued before 0.11.0 recorded it.
  The history CSV gains a last column, `decision_requested_status`, so a sheet reading columns by position
  reads the same cells; the PDF prints `asking for <status>` on the request's line. Additive.
- **The OWASP figures say what they leave out.** `GET /api/v1/rule-sets/coverage` gains `owasp`: how many
  rule files are placed in a category of the 2021 edition, by their own tag or by CWE (`byCwe`), and those that are not,
  by reason (`ONLY_2025_EDITION`, `ONLY_2017_EDITION`, `NOT_DECLARED`; read an unknown reason by its
  name). `GET /api/v1/owasp/coverage` gains `unplacedCode`, the open code findings no category holds.
  Both additive.
- **Two routes.** `GET /api/v1/integrations`, for any account, lists every integration with `key`,
  `family`, `name`, `enabled`, `updatedAt` and `updatedBy` — the last two `null` until a governor switches
  it, and `updatedBy` `null` too for a reader without a governance role.
  `PUT /api/v1/integrations/{key}/enabled` with `{"enabled": true|false}` is the platform governor's
  alone: 404 for an unknown key, 400 without `enabled`, and the same state again changes and records
  nothing ([REST API reference](https://github.com/asmolabs/vectispire/blob/main/docs/en/api/rest_api_reference.md)).
  Their operation ids in `openapi.json` are `listIntegrations` and `setIntegrationEnabled`; every id
  0.11.x publishes keeps its name.
- **Two 409 causes**, each naming the key in the member `integration`:
  `urn:vectispire:problem:integration-disabled` on a gesture that needs a disabled integration — opened,
  for a feature that reads an AI provider, by *AI unavailable — provider disabled*; and
  `urn:vectispire:problem:integration-in-use` on the governor's switch, for the SIEM transport an enabled
  export sends over and for a notification channel with somewhere to send ([409 causes](errors.md#409-causes)). The `integration-disabled` detail, and the
  reason a checklist line fed by a suspended forge connection carries, name the route that enables the
  integration, `PUT /api/v1/integrations/{key}/enabled`, for a client of the API; the interface shows a
  sentence of its own for each of the three causes, in its language, naming the key and the screen. The
  type and the member are what a client reads, and they are as stated.
- **A forge connection carries `state`** — `active`, or `suspended` while its forge's integration is
  disabled — **and `integration`**, `forge.gitlab` or `forge.github`, the key that resumes it.
- **The tracker token's state carries `state` and `integration`.** `GET` and
  `PUT /api/v1/settings/ticket-token` answer `state` — `active`, or `suspended` while the tracker's
  integration is disabled — and `integration`, the key that resumes it (`tracker.jira`…); both are `null`
  while no tracker is chosen. `PUT /api/v1/issues/{id}/ticket` and `POST /api/v1/issues/{issueId}/tickets`
  answer 409 `integration-disabled` for a suspended tracker, where they answered 200 and 201.
- **`PUT /api/v1/settings` refuses a disabled tracker.** Saving `ticket_provider` naming a tracker whose
  integration is disabled answers 409 `integration-disabled`, naming it in `integration`, and writes
  nothing of the save, where it answered 200. `none`, and the tracker already configured sent back
  unchanged, are saved as before.
- **The ticket webhook of a disabled tracker answers 200 and applies nothing.** An authenticated delivery
  to `POST /api/v1/tickets/webhook/{provider}` while that tracker's integration is disabled is answered
  `200`, `matched: false`, with `actionTaken` beginning `ignored_integration_disabled`; a delivery without
  the secret is refused `401` or `403` as before. Not a 409: the tracker would retry, and GitLab disables a
  webhook after repeated failures. Its body enters the replay check: the same delivery sent again after
  re-enabling is answered *"Delivery already processed"*, and a change made in the tracker meanwhile is
  not caught up. The configured tracker's suspension holds on every provider's path, which the one
  webhook secret opens alike: a delivery to another tracker's path is ignored too while it lasts.
- **A new no-data reason, `forge_integration_disabled`**, in a checklist measurement's `reason` and
  everywhere that list of reasons is answered; a client switching over the reasons meets one it did not
  know.
- **A new audit operation, `INTEGRATION_ENABLED_CHANGED`**, sent to the SIEM as `VECTI-SEC-019`, the
  security setting change ([SIEM event catalogue](../integrations/siem.md#event-catalogue)).
- **The OWASP grid as CSV: `GET /api/v1/owasp/coverage/export.csv`.** One row per category in the
  standard's order — state, open findings, the reason as a code and as a sentence in `language` (`en`,
  the default, or `fr`; anything else is a 400), the category's declaration, and the scope on every row —
  with the grid's `project_id` / `solution_id` and the grid's refusals. A new route.
- **The evidence bundle gains `15_owasp_top10_coverage.json`**, the OWASP Top 10:2021 grid with its
  declarations at the time of export, within the caller's allowance: a key restricted to some targets
  takes the grid of those targets. The manifest's `version` is `1.5`. A tool that checks the list of
  files against a fixed set sees one more.

### New {#new-100-rc1}

- **The document signing key can be rotated** without making what it signed unverifiable: configure a new
  key and restart; the previous one stays published as retired, and a compromised one can be revoked
  (`VECTISPIRE_SIGNING_REVOKED_KEYS`). The procedure is in [Rotation and
  purge](../administration/maintenance.md#rotating-the-document-signing-key), and a nightly drill executes
  it against the image. The record of published keys starts on the first start of this release: start
  once before rotating.
- **`/actuator/encryption`**, the sealed stores' census, and the second-factor reset — both above.
- **A scan is claimed only by a worker that can run it now.** An agent says in its `hello`, and again when
  it changes, which executors it has and whether each can run anything — a Docker daemon that answers a
  ping, a Kubernetes API that lists the scans' namespace and lets its Role create a pod — and is handed only
  the kinds of target an available one runs: nothing while its daemon is down, no image scan on Kubernetes.
  The built-in worker asks its daemon before each round. The scan waits, with no attempt spent, and the
  agents page says why: an **Executors** column, **No executor** on a waiting scan none can run, and a
  notice for a built-in worker whose daemon does not answer. **An agent of the previous release announces
  nothing and claims as it always did**
  ([agents](../administration/agents.md#executor-availability)).
- **The agent of the previous release is tested on every change**: CI runs the newest release's signed
  agent image against the control plane being built, and fails unless it claims and finishes scans.
- **The OWASP coverage page names the edition it scores**, the OWASP Top 10's 2021 edition. 1.0 stays on
  it; the 2025 edition will be added beside it later.
- **The OWASP grid exports to CSV**, from **Export CSV** on the grid, for the scope on screen and with
  its reasons in the interface's language; and the signed evidence bundle now carries the grid.
- **Every create and edit dialog is a form**: Enter submits it, a second submit while one is in flight
  sends nothing, and the fields the server requires are marked. The server still decides, in its own
  words.
- **The integrations' registry.** Each outside system is an integration keyed `<family>.<name>`: the
  forges (`forge.github`, `forge.gitlab`), the SIEM transports (`siem.webhook`, `siem.syslog_udp`,
  `siem.syslog_tcp`, `siem.syslog_tls`), the AI providers (`ai.ollama`, `ai.openai`), the notification
  channels (`notification.webhook`, `.teams`, `.slack`, `.discord`, `.mail`) and the trackers
  (`tracker.gitlab`, `.github`, `.jira`, `.servicenow`). Every one of them starts enabled; one added
  later — Bitbucket first — arrives disabled. The switch is on *Administration → Integrations* (below), or
  through the API. **Every family acts on it in this release.**
- ***Administration → Integrations*, the registry's screen.** Every account reads it, by family, with each
  integration's state and its last change — when, and by whom for a governance role; the platform governor
  alone is offered a switch. Switching off asks first and says what is suspended and that nothing is
  deleted; switching on resumes without asking. A refusal is shown on the row it names, by its cause —
  `integration-in-use` with what still uses it, or any other in the server's words. The forms
  follow it: the forge connection form, the SIEM protocol, the tracker — now a list rather than a text
  field — the AI provider and the notification channels' addresses offer no disabled integration for a new
  choice, and a configuration already on one reads *suspended* with a link to the screen
  ([integrations](../administration/integrations.md)).
- **An AI provider may be disabled while in use, and nothing answers in its place.** Every feature that
  reads it — the OWASP report from the button or after a scan, the advisor's explanation, the endpoint
  test — then answers 409 `integration-disabled`, *AI unavailable — provider disabled*, before anything is
  recorded, and the other provider is never asked: an Ollama review does not quietly move to OpenAI.
  `GET /api/v1/ai-advisor/status` gains `providerEnabled`, and lists suggestions without asking a disabled
  provider. Choosing a disabled provider in the settings, or turning model review on over one, is refused
  409 `integration-disabled` ([AI review](../administration/settings.md#ai-review)).
- **A notification channel with somewhere to send cannot be disabled**: 409 `integration-in-use`, the
  refusal listing what uses it — a URL or recipients in the notification settings, a team's own webhook,
  the checklist reminders. A channel not in use may be: it leaves the Notification Center's list, its test
  answers 409 `integration-disabled`, configuring it is refused 409 `integration-disabled` with nothing of
  the save written, nothing is queued for it, and a row queued for it all the same waits in the outbox,
  uncounted, until it is on again ([each channel is an integration](../integrations/notifications.md#channel-integrations)).
  A save that configures a channel and the governor's switch are ordered by the channel's row, as for a
  SIEM transport. `PUT /api/v1/settings` now writes its values in one transaction.
- **A scan's delta reaches Teams, Slack, Discord or mail with no webhook configured.** Whether a delta was
  built was decided by the generic webhook alone — the global URL or a team's — so a deployment announcing
  only to another channel was never sent one.
- **A forge whose integration is disabled suspends its connections, never deletes them.** Each keeps its
  row, its encrypted token, its snapshot, its import links and its change-review readings, and reads
  *Suspended — integration disabled* on the forge connections screen. Nothing goes to that forge:
  creating a connection of that kind, a discovery, an import's preview and the import, a new token and a
  new network statement or CA answer 409 `integration-disabled`; renaming, deleting and reading still
  work. A discovery queued before the switch waits, `pending` and uncounted. A `change_review` line it
  fed reads no data with `forge_integration_disabled` — never a pass, even over a reading that passed
  before. Switching the forge back on resumes everything as it was
  ([forge connections](../administration/forge-connections.md#when-the-forges-integration-is-disabled)).
- **The SIEM transport in use cannot be disabled, and a disabled one sends nothing and loses nothing.**
  The governor's switch of the transport an enabled export sends over answers 409 `integration-in-use`:
  point the export elsewhere, or switch it off, first. `PUT /api/v1/siem/config` with `enabled: true`
  over a disabled transport, and `POST /api/v1/siem/test` of one, answer 409 `integration-disabled`;
  switching the export off is always saved. Should a transport be off under an enabled export all the
  same — a row changed by hand — its events wait in the outbox, pending, no attempt counted, offered again
  every five minutes, and leave once it is enabled again
  ([SIEM](../integrations/siem.md#each-transport-is-an-integration)).
- **A tracker whose integration is disabled is suspended, never deleted.** With the configured tracker's
  integration off, nothing reaches it and its token does not leave its row: the hourly sweep opens and
  closes no ticket and says so once in the log, not every hour; the daily token check asks nothing and
  announces nothing — a tracker switched off is not a token that stopped working; saving a token stores it
  without asking the tracker. Attaching a ticket by hand to that tracker, or choosing it in the settings,
  answers 409 `integration-disabled`. Its inbound webhook is still authenticated, then answered and
  ignored: no triage is queued from it, and the server log says so once per suspension rather than at
  every delivery. The
  token, the settings, the pinned CA and the issues' references are kept, the tracker card reads
  *Suspended — integration disabled*, and switching it back on resumes everything as it was
  ([tickets](../integrations/ticketing.md#tracker-suspended)).

### Security {#security-100-rc1}

From a full review of `develop` before this release. Every finding is fixed, or documented as a residual
risk where a fix would be a decision of its own:

- **Four-eyes: a second identity is no longer one the requester made.** An approval — of a triage, an
  account change, a checklist sign-off, a checklist template version's publication or retirement, or a
  report plugin's manifest — is refused (`409`, `approver-not-independent`) when its requester created the
  approver's account, reset its password or changed its role within the last 30 days
  (`four_eyes_independence_days`, the platform governor's). And creating an account with a role that
  approves, raising a role to one, or resetting the password of an account that holds one now waits for a
  second administrator: `POST` and `PATCH /api/v1/users` answer `202` with the request, which
  `/api/v1/account-requests` lists, approves and rejects, and the Users screen shows. An administrator
  alone still applies it at once. With four-eyes off, nothing changes
  ([Four-eyes approval](../administration/four-eyes.md#an-approver-the-requester-administered)).
- **Sign-in lockout is per client.** The five-failure ceiling counts an account's failures from one
  client, beside a ceiling of fifty from every client together, against guessing spread across machines.
  Someone who knows an account's name can no longer keep its owner locked out from one machine. A success
  clears only its own client's counters; the second-factor budget stays per account.
- **The account's budget across every client no longer locks its owner out.** Past fifty failures a
  quarter of an hour from everywhere, a sign-in from an address that has not signed in to the account in
  thirty days is answered `429` with the code `account-throttled` and `Retry-After`, before any hashing;
  the owner's usual address, or a sign-in sending the second factor with the password (`mfa_code`), gets
  through. Known addresses are kept in the database (V101), each refusal is audited and the log warns
  once per account and quarter of an hour; every ceiling is a `VECTISPIRE_SIGN_IN_*` setting.
- **Behind a proxy, the client is read from every `X-Forwarded-For` line.** Only the first line was read,
  so behind a proxy that appends its hop as a line of its own (HAProxy's `option forwardfor`) the client
  the throttles counted and the audit log named was not the one the proxy saw. Every line is now read, in
  order; a port after an address (`203.0.113.7:51234`, `[2001:db8::7]:51234`, as some cloud gateways
  write it) is dropped, so a client is one address whatever its source port; and a value that is no
  address at all stands for the trusted proxy that wrote it. Nothing to configure: the same
  `VECTISPIRE_TRUSTED_PROXIES` decides whom to believe.
- **Password checks are bounded across every caller.** Each sign-in, password change and API key check
  runs an Argon2id derivation of 19 MiB, and the sign-in ceilings count per address and per account, not
  in total. At most `VECTISPIRE_SIGN_IN_DERIVATIONS_CONCURRENT` run at once — by default one per
  processor, at least two, within a quarter of the heap; past it a check waits up to
  `VECTISPIRE_SIGN_IN_DERIVATIONS_QUEUE_WAIT` (two seconds), then the request is answered `503`
  `unavailable` with `Retry-After`. The answer is the same for every name, counts against no budget, and
  the sign-in screen says the server is busy. The log warns once a minute while it lasts.
- **One reading of the `Authorization` header** for authentication, sessions and the refused-token
  ceiling, so every bearer token meets the ceiling and its audit entry.
- **A repository URL naming Vectispire's own Docker daemon, database or cluster API is refused**, when it
  is entered and again whenever a scan is built, whether or not the host allowlist names it. A remote
  agent's own daemon is not known to the control plane and stays protected by the agent's isolation and
  its socket proxy, as the configuration reference says.
- **The secrets step reads gitleaks' report only as a regular file**, never through a link, and no larger
  than the scanner output ceiling; past it the step fails rather than reporting nothing.
- **The scanned repository no longer configures its own scanners.** Its `.checkov.yaml` and
  `.checkov.yml`, `.gitleaksignore` and every `.semgrepignore` are removed from Vectispire's clone
  before any scanner runs, wherever they sit in the tree: they could keep findings out of a scan, and
  the clean report then resolved them and passed the gate. The repository itself is untouched, and the
  removal is logged; a finding to set aside is an exception recorded in Vectispire. **The removal runs on
  the executor: an agent of an earlier release still honours these files until it is upgraded, so
  upgrade remote agents with the control plane.** Inline suppression comments (`nosemgrep`,
  `checkov:skip=`, `gitleaks:allow`) are unchanged.
- **On the Kubernetes executor, a scanner starts only once its pod is cut off from the API server.** A
  network policy can reach a new pod a moment after it starts; each scan pod now checks before its scanner
  runs, and fails the step if the cut never comes. Where the policy drops rather than refuses, this costs
  up to two seconds a pod. The executor's isolation probe waits the same way before it decides.
- **On the Kubernetes executor, the agent sends its service account's token only to the cluster's API
  server.** It reads the address from `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT`, which a
  variable in the pod's spec replaces, and now refuses to start unless that host resolves only to the
  addresses of `kubernetes.default.svc`. Do not set either variable in `agents.extraEnv`; the agent's pod
  needs the cluster's DNS.
- **A scanner killed at its memory limit is a failure** even when the container runtime does not report
  `OOMKilled`, so a killed run's partial output is never read as a report.
- **Declared and discovered API paths are compared literally beside their parameters, in bounded time.**
- **The settings screen's administrator-only fields, the model endpoint test and the SCIM and sign-on
  binding rules** — all above.
- **Documented residual risks**: the roles do not separate an administrator from acting through an
  account they administer (four-eyes covers decisions, not that); and the clone reservations cover the
  control plane's own endpoints, not those of a remote agent's host. The architecture's security documents
  say both.
- **Dependencies**: Guava 33.7.2 (GHSA-xxph-c9ww-hj94) and the refreshed base images above; `npm audit`
  reads zero across the interface's whole tree, development dependencies included (vitest 4.1.12,
  happy-dom 21, Playwright 1.64.1).

### Fixed {#fixed-100-rc1}

- **A plugin kept in a private registry is verified on the Kubernetes executor.** cosign, verifying the
  plugin's signature in a scan pod, read the registry anonymously, so every such plugin was refused as
  `registry_authentication_required`, whoever had signed it. The Docker executor hands cosign its own pull
  credentials. The chart now mounts a pull secret into the agent
  (`agents.kubernetes.registryCredentials.secretName`), and the agent hands cosign that secret's entry
  for the plugin's registry alone, for the run alone, redacted from what it says. A secret mounted without
  a `config.json` stops the agent at start.
- **The Kubernetes executor now matches dependencies against the publisher's vulnerability database.**
  The database is some 3 GB, and every step that moved it failed, so the dependency step of every scan
  reported "absent":
  - the download pod's volume was sized to the 256 MiB output ceiling, and the pod was evicted;
  - the copy onto the matcher's cache volume ran in a receiving container of 64 MiB, which was OOMKilled;
  - that copy, and every other one, was bounded by the five-minute start timeout, whatever its size.

  Each writable mount now declares what it may hold, and the download declares 12 GiB. The receiving
  container has the scanner's memory, at no cost in scheduling. A copy is given the start timeout plus its
  size at 8 MiB/s. The Docker executor was not affected. `scripts/kubernetes-scan-check.sh` now moves a
  gigabyte through the cache, since the database it plants for the check is a few kilobytes and so never
  tested this path.
  On k3s, the server must also run with `--egress-selector-mode=disabled`: through its default agent tunnel,
  an exec to another node loses its standard input past about 100 MB and never ends, which the nightly hit
  on that gigabyte. The installation guide says so, and the check starts its server that way.
- **A code finding whose rule declares a CWE but no OWASP category is placed by its CWE**, from OWASP's
  own lists of the CWEs each category of the 2021 edition maps. Most upstream rules declare only a CWE, so their
  findings entered no category and the category read "nothing found". An existing issue gets its
  category at its target's next scan; fingerprints do not change, so no triage is lost. Expect the OWASP
  grid's figures to move after that scan. Findings from a previous-minor agent, which does not send the
  CWE, stay unplaced and are counted under the grid.
- **A rule tagged only with another OWASP edition** (`A01:2025`) ran and its findings reached the backlog,
  but the grid placed none of them without saying why. 1.0 still scores the 2021 edition (decision 0046);
  the rule sets screen now names how many rule files declare only another edition.
- **The French interface showed the server's English sentence** for a gate violation's reason and for
  every refusal. Both are now translated from the violation's `rule` and the problem's `code`; where a
  value is not a field of its own (a policy's threshold, the uncovered ecosystems), the server's sentence
  stays as the line's tooltip.
- A sign-in with a User-Agent longer than 255 characters answered 500 for an account with a second factor,
  after its password had been accepted.
- Enabling a second factor with a secret containing no Base32 letter answered 500; it is a 400.
- Replacing a team's members or targets, or deleting a team, could stop halfway and leave the team with
  none; each write is now one transaction. A target sent twice is one grant, in the response and the audit
  entry too.
- A long team description or checklist reminder could be cut in the middle of a character.
- A branch coverage rule wrote "branchs" into the evidence a sign-off freezes; measurements already stored
  keep their text. A suite pattern starting with `*` now matches suite names starting with `*`.
- The high-impact fixes on the posture page are read inside one transaction.
- The API chain's filters ran a second time, as no-ops, outside the chain; they run in the chain only.
- Temporary directories left by the rule catalogue fetch are removed like every other.
- **Two control planes no longer open two tickets for one issue.** Every instance runs the hourly ticket sweep,
  and two passes that overlapped both asked the tracker for the same issue. The sweep now claims each issue
  before asking (migration V95, two nullable columns on `t_issue`): a pass that loses the claim leaves the issue
  to the other, a refused attempt gives the claim up, and a claim whose instance died is taken over after ten
  minutes. One instance, what this release supports (above), never met this.

### Performance {#performance-100-rc1}

- **The first load test**, on an estate of 300 targets, 75,000 issues and a million component rows
  (the report and the harness: `docs/analysis/en/2026-10-30_load_test_1.0.0-rc.1.en.md`, `load/`; the
  sizing it supports: [Sizing](../administration/sizing.md)). Under two pipeline gate calls a second the
  control plane did not hold: the gate read the whole inventory at each verdict, held the ten database
  connections, and every other route queued behind it — sign-ins at 47 s, a third of the agents' claims
  timed out. Three fixes, the same estate, unloaded:
    - **A gate verdict reads its target's ecosystems, not every package of the estate** (V96): 1.85 s →
      45 ms. The dashboard (2.9 s → 0.5 s), the security overview (2.0 s → 0.17 s) and the OWASP grid
      (0.75 s → 0.37 s) asked the same of every target, and now read one index entry per target and
      ecosystem.
    - **Whether a scan holds its SBOM is a column** (V98): MySQL read every stored SBOM to test it for
      null, twice per call of the licence summary (1.2 s → 20 ms), the scorecards (1.35 s → 0.2 s), the
      posture analytics (1.4 s → 0.27 s) and the licence inventory.
    - **The scan history is read from an index** (V97): the scans list and the dashboard's recent scans
      sorted the whole table, SBOMs included — 630 ms → 110 ms.
- Measured after the fixes, with ten very active people, two gate calls a second and scans finishing: no
  error, the gate under 0.1 s and every screen under 0.6 s at p95 but the dashboard (2.1 s), the
  inventory search, the licence inventory and the OWASP grid (about 1 s). At fifty such people the
  database's four cores were saturated; what uses them is in the report, with what each would take.
- The interface's first download falls from 932 kB to 612 kB: the shell and the Lara and Nora themes load
  when needed, and the build now fails if an eager import pulls a screen back in.
- Translations, the OWASP weekly heatmap and the repositories, agents, issues, solutions, project
  checklist and checklist templates pages compute once what they used to recompute on every change.
- API discovery reconciles endpoints with ingress paths by prefix lookup rather than comparing every pair.
- The licence inventory and the licence conflicts asked for no target — the administrator's licence
  screen — are served from memory: each target's entries are kept beside the licence tallies and read
  again only when that target's scans, components or build SBOMs move, or when the target is deleted;
  the policy and the targets' names are applied at each call. About 250 ms a call falls to about
  40 ms on two hundred targets of two scans and 250 components. The answers do not change, order
  included. The control plane holds up to about 50 MB more per thousand such targets once their
  inventory has been asked for, less where targets share components.

## 0.11.2 — 2026-10-27

0.11.2 runs scans on a Kubernetes cluster that has no Docker. With `agents.executor: kubernetes`, the
in-cluster agent runs each scanner as a pod of its own, in a namespace under Pod Security `restricted`
([decision 0045](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md)).
It is a **preview**: image targets are not scanned by it yet. Nothing changes for an installation that
keeps Docker. What follows is against 0.11.1.

### Before you upgrade {#before-you-upgrade-0112}

- **No migration and no API change.** Going back to 0.11.1 is a matter of images.
- **The chart mounts the in-cluster agent's credentials at `/etc/vectispire/secrets`**, not `/run/secrets`,
  in both shapes. There is nothing to do with the chart. A deployment written by hand from the chart's agent
  needs the same change before it uses the Kubernetes executor: a read-only volume at `/run/secrets` leaves
  the kubelet nowhere to mount the service account's token, and the agent never starts.
- **With `agents.executor: kubernetes`**:
  - `agents.kubernetes.apiServer.cidrs` is required while the network policy is on. List the endpoints of
    the `kubernetes` Service (`kubectl get endpoints kubernetes -n default`).
  - The scans' namespace is `<release>-scans` by default. Using one the chart did not create needs
    `agents.kubernetes.acknowledgeExistingNamespace`.
  - **The agent refuses to start** unless the scans' namespace refuses a privileged pod (Pod Security
    `restricted`, checked with a dry run), and unless a probe pod, offline and online, cannot reach the API
    server. A CNI that ignores NetworkPolicy fails the second check. `scripts/k8s-executor-spike.sh`
    measures both on your cluster beforehand.
  - The matcher's database is kept on a claim in the scans' namespace (`agents.kubernetes.matcherCache`,
    10Gi). The claim is kept when the release is removed.
  - **Kubernetes 1.30 or later**, and the right to create a cluster-scoped `ValidatingAdmissionPolicy`: the
    chart renders one that keeps scan pods on the agents' pool. Turning it off needs
    `agents.kubernetes.admissionPolicy.acknowledgeUnpinnedScanPods`.

### Changes an integration can see {#changes-an-integration-can-see-0112}

- None in the REST API, the agents' protocol or the exports. An agent using the Kubernetes executor
  announces `kubernetes` as its scanner engine.

### New {#new-0112}

- **The Kubernetes scan executor (preview).** Each scanner run is a pod: a static busybox receives the
  workspace over `exec`, the scanner runs in the closed shape, and a holder keeps the pod so its output is
  read back over `exec`:
  - the closed shape: no capability, no privilege escalation, read-only root, the workspace owner's uid,
    seccomp, limits equal to requests, no service account token;
  - the scanner's standard output goes to a file, never through the kubelet's rotating log;
  - each pod is deleted after its run, and the agent removes at start what a crash left;
  - every Kubernetes outcome is a named failure, never an empty result.

  The chart renders the namespace, the agent's Role (pods, `pods/exec`, `pods/log` in that namespace
  only), a deny-all policy for scan pods, the agents' egress rules for the steps that need the network, and
  the database cache. See
  [Agents in the cluster without Docker](../getting-started/installation.md#agents-without-docker).
- **`scripts/kubernetes-scan-check.sh`** installs that shape in k3s, with a server and an agents' node, and
  runs a scan through it end to end: every scanner must find what was planted for it. The nightly runs it.

### Security {#security-0112}

A review of the executor found nothing critical or high. What it found is fixed:

- **The scans' namespace is checked rather than trusted.** The agent proves at every start, with a dry run of
  a privileged, root, host-mounting pod, that Pod Security refuses it there. This check cannot be turned off.
- **One scans' namespace per release by default.** Each release's online policy selects only its own
  agent's pods, so two releases never share policies or the Role's reach.
- **Scan pods never reach the API server**, whatever `excludeCidrs` covers; only the agent's own policy
  allows it.
- **The network probe has a positive control**, so a missing or broken `nc` stops the start instead of
  reading as "blocked".
- **What a scanner writes is brought back as regular files inside its mount, and nothing else.** A link, a
  name outside the mount, a path through a link, a name with a line break or a sparse entry is refused, and
  the total is capped.
- **The work volume has a size**, and an output that cannot be read back fails the step instead of reading
  as empty.
- The control plane is kept off the scan pods' nodes and off the executor's agent pod's.
- **Scan pods stay on the agents' pool even if the agent is compromised.** An admission policy refuses any pod
  in the scans' namespace without the pool's node selector, with a `nodeName`, or with a service account token.

### Fixed {#fixed-0112}

- The in-cluster agent's credentials, mounted read-only at `/run/secrets`, hid the service account token's
  mountpoint: an agent that needed the token could not start.

## 0.11.1 — 2026-10-25

0.11.1 links a checklist's contact profiles to accounts and reminds them of their open lines weekly,
pages the inventory and history lists on request, says in the OpenAPI document which response fields
the server sends as `null`, and closes the security and correctness defects found after 0.11.0. What
follows is against 0.11.0.

### Before you upgrade {#before-you-upgrade-0111}

- **Back up the database.** Migration V91 runs at startup and has no way back: going back to 0.11.0
  means restoring that backup and the previous image digest
  ([backup and restore](https://github.com/asmolabs/vectispire/blob/main/docs/en/BACKUP_AND_RESTORE.md)).
- **The weekly checklist reminders stay off until someone switches them on**
  (`checklist_reminders_enabled`, [settings](../administration/settings.md#notifications)). Before
  switching them on, configure the mail relay, set `VECTISPIRE_PUBLIC_URL` for the links, and give an
  e-mail address to every account a profile is linked to: an account signing in through SSO gets none from
  the identity provider — only the Users screen and SCIM write one — and its profiles' lines go to the
  CISOs instead ([contacts and weekly reminders](../guide/security-checklists.md#contacts-and-weekly-reminders)).
- **A configuration value that is surely a mistake now stops the start with a message naming it:**
  `VECTISPIRE_SCAN_MAX_CONCURRENT` below 1 (it was silently read as 2; to switch the worker off, use
  `VECTISPIRE_EMBEDDED_WORKER=false`), and a session, leader or queue duration under one second, such as
  `VECTISPIRE_SESSION_IDLE=60` with no unit, which was read as 60 ms.
- **A remote agent whose `VECTISPIRE_AGENT_WAIT` or `VECTISPIRE_AGENT_RETRY` is under `1s`, or whose
  `VECTISPIRE_AGENT_HEARTBEAT` is under `5s`, no longer starts**; it used to run on the floor in silence.
  The message names the variable and its value — `30` with no unit is 30 ms: write `30s`. Check these
  three variables on every agent before upgrading it. A value over its ceiling (`5m`, `5m`, `10m`) still
  starts, lowered to the ceiling, with a warning naming the variable.

### Changes an integration can see {#changes-an-integration-can-see-0111}

- **The ticket webhook's refusals (400, 401, 403) are RFC 9457 problem documents** with the reason in
  `detail`, no longer the success body with `matched: false` and `actionTaken`.
- **SCIM answers a missing user or group (404) and a taken `userName` or `displayName` (409, `scimType`
  `uniqueness`) in SCIM's error schema** instead of an empty body. A group renamed (`PUT` or `PATCH`
  `/scim/v2/Groups/{id}`) to a `displayName` another group holds is the same `409`, with nothing changed:
  the `PUT` answered `500`, and a `PATCH` rename — `replace` with the path `displayName`, or `displayName`
  in the value — was not applied at all, answering `200` with the old name. A group `displayName` past
  100 characters is `400`, no longer `500`. A `PATCH` `replace` of a group's `members` replaces them (RFC
  7644 §3.5.2.3), with the path `members` or `members` in the value, and an empty list removes everyone: it
  was read as an `add`, so a person the directory took out of the group kept the team and what it grants.
  Like a `PUT`, it removes the unlisted members whoever added them. An unknown member is skipped, as an
  `add` skips it; an `add` naming an id no account holds, which answered `500`, is skipped too.
  The OpenAPI document declares, with the `ScimErrorResponse` schema, every refusal the routes answer in it: the `400`s (`scimType` `invalidFilter` on the user
  list), the `403` on an administrative account (`PUT`, `PATCH`, `DELETE /scim/v2/Users/{id}`), the
  `404`s and the `409`s; and it declares the `201` a creation (`POST /scim/v2/Users`, `/Groups`) answers,
  where it said `200`.
- **Each line of the OWASP Top 10 grid (`GET /api/v1/owasp/coverage`) carries `reason` beside `because`,
  which is kept:** `code`, one of fourteen (`NO_SCANNER` … `REPOSITORIES_NOT_EXAMINED`), and its values —
  `types`, the finding types it names by wire name, and for a scope examined in part `missing`, `applicable`
  and `gaps` (each `gap`, `NEVER_SCANNED`, `LAST_SCAN_FAILED`…, with its count of `targets`).
- **The OWASP report's PDF (`GET /api/v1/repositories/{id}/owasp-review/export.pdf`) takes
  `language=en|fr`**, English by default; another value answers 400.
- **`GET /api/v1/issues` takes `identifier`**: the issues whose identifier is exactly the one given, case
  aside, within the caller's visibility; `search` keeps matching a substring. One longer than 255
  characters, the length of the column, answers 400; the OpenAPI document declares that bound
  (`maxLength`).
- **The list routes' free-text searches answer 400 past 500 characters**, with the reason in `detail`:
  `search` on `GET /api/v1/issues` and `GET /api/v1/audit-log`, `name` on `GET /api/v1/inventory/search`
  and `/api/v1/inventory/versions`, `q` on `GET /api/v1/blast-radius/explore`. Five hundred is the
  longest column any of them reads, so no answer is lost; they were sent to the database at any length.
  The OpenAPI document declares the bound (`maxLength`), and the search boxes of the issues, the audit
  log, the component search and the blast radius take no more — and say so under the box ("500
  characters at most") once it is full, rather than ignoring further typing without a word.

- **The inventory lists page on request: `limit` and `offset` on `GET /api/v1/repositories`,
  `/api/v1/containers`, `/api/v1/users`, `/api/v1/teams`, `/api/v1/api-keys`, `/api/v1/admin/agents` and
  `/api/v1/projects/{id}/reports`.** Without either, each answers what it answered — the whole list, as the
  same array (the report runs: the latest 200) — so nothing changes for a client that does not ask. With
  `limit` (1 to 500) and `offset` (zero or a multiple of `limit`), it answers the same array cut from what
  the caller sees, a page shorter than `limit` being the last; the report runs then reach past the latest
  200. A `limit` outside 1–500, an `offset` between two pages or an `offset` without a `limit` answers 400
  with the reason in `detail` — never a quietly shorter page. The repositories and the images are now
  listed by `id`, the agents by name then `id` and the keys newest first then by `id`, so that the pages of
  a list are the list cut in pieces; a list without a page has the same rows as before. `GET /api/v1/users`
  gains `total`, every account whether or not the page shows them all. The forge discovery's repositories
  and the import selection keep their bounds and their sentences, now one rule shared with these lists.

- **More reads page on request: `limit` and `offset` on `GET /api/v1/history/repositories`,
  `/api/v1/attack-paths/overview`, `/api/v1/licenses/inventory` and `/api/v1/licenses/conflicts`; `offset`
  on `GET /api/v1/scans`; `startIndex` and `count` on SCIM's `/Users` and `/Groups`.** Without them each
  answers what it answered. The first four take the inventory lists' rule above, the visibility applied
  before the cut. The triage history's repositories are ordered most recently scanned first and
  never-scanned ones last, by `id` among equals; the attack-path overview by repository `id`. The licence
  inventory and its conflicts keep their unpaged order, which was never one: a page is cut from the
  inventory ordered by target, package and version, so the pages hold every entry, in that order. The scan
  history keeps its `limit` — 50 by default, brought within 1–200, never refused — and takes an `offset`,
  zero or a multiple of the limit as read, 400 otherwise; for a reader of more than 1,000 targets, `offset`
  plus `limit` is 10,000 at most, 400 beyond. **A restricted reader's scan history is now their
  own latest scans**, read with the visibility in the query: it was the estate's latest `limit` narrowed
  afterwards to theirs, often none while their own existed; a reader of the whole estate reads the same
  rows. SCIM pages as RFC 7644 does, out-of-range values interpreted rather than refused
  ([SSO](../administration/sso.md#provisioning-from-the-directory-scim)); `/Users` used to accept both
  parameters and ignore them.

- **The OpenAPI document says which response fields the server sends as `null`** on the issues and what
  carries them: 34 fields of an issue — the triage and ticket routes' `IssueView` (`POST
  /api/v1/issues/{id}/triage`, `POST /api/v1/issues/triage`, `PUT /api/v1/issues/{id}/ticket`), the
  backlog's rows (`GET /api/v1/issues`, with `slaDueAt`, `slaState` and `slaDays`) and the detail (`GET
  /api/v1/issues/{id}`, with a sighting's `version`) — a triage decision's optional fields and an issue's
  in the triage history (`GET /api/v1/history/repositories/{id}`), the EPSS ranking's `cvssScore`,
  `epssScore` and `epssPercentile` (`GET /api/v1/epss/priorities`), and a plugin activation's
  `projectName`, `solutionId`, `solutionName` and a report plugin's `pluginName`. Each is typed with
  `"null"` beside its type and a description of when, where the document said `string`, `integer`,
  `number` or `boolean`; the server already sent these nulls, and no response changed. A client generated
  from the document now types them `T | null`.

### New {#new-0111}

- **Administrators lift a federated account's password-change requirement from the Users screen**
  (`DELETE /api/v1/users/{id}/password-change-requirement`). It is refused for an account that signs in
  with its own password, for one's own account, and for a superuser's unless by a superuser. The lift
  discards the account's local password and closes its sessions, so the account signs in through the
  identity provider only: a password an administrator once typed for it does not stay valid. It replaces
  the SQL statement 0.11.0's *Before you upgrade* gave for the accounts the SCIM directory created
  ([users and teams](../administration/users-and-teams.md#the-password-change-requirement)).
- **A token's change of state is pushed once**, for the tracker token and for each forge connection: an
  audit entry (`INTEGRATION_TOKEN_EXPIRING`, `INTEGRATION_TOKEN_STOPPED`, `INTEGRATION_TOKEN_RESTORED`), a
  SIEM event (`VECTI-SEC-038` at 4, `VECTI-SEC-039` at 7, `VECTI-SEC-040` at 2) and a message on every
  configured notification channel — never the token itself, and for the tracker never its address, which
  only administrators read: the tracker is named by its kind. Replacing a refused tracker token announces
  it working again ([notifications](../integrations/notifications.md#integration-token-alerts),
  [SIEM](../integrations/siem.md)).
- **The OWASP Top 10 grid explains each category in the interface's language**, and the OWASP report's PDF
  follows the reader's language for its own words, includes the repository's coverage grid (the ten
  categories with their state and why), and prints the model's text as written.

- **A checklist's contacts are linked to accounts and reminded weekly.** The profiles a template's contact
  column names — *PO*, *BA*, *Arch*, every value but `AUTO`, a cell such as *PO / BA* naming both — are
  listed on the checklist's page under **Contacts**, each linked to an account that can fill the checklist
  in (`GET`, `PUT`, `DELETE /api/v1/projects/{id}/checklists/contacts/{profile}`, and `/candidates` for the
  accounts offered). With the new setting **Remind checklist contacts weekly** (`checklist_reminders_enabled`,
  off by default) and the mail relay configured, each linked account receives once a week the lines of its
  profiles still unanswered or waiting for confirmation, and the CISOs the profiles nobody is reminded for —
  linked to nobody, or to an account deleted, deactivated, unable to fill the checklist in or without an
  address. Audited as `CHECKLIST_CONTACT_CHANGED` and `CHECKLIST_REMINDER_SENT`; migration V91 adds
  `t_checklist_contact` ([security checklists](../guide/security-checklists.md#contacts-and-weekly-reminders),
  decision 0044).

### Security {#security-0111}

- **The API discovery reports at most 50,000 endpoints per repository, and 50,000 paths per contract.**
  Past that, the step fails with a message saying so and the repository keeps its previous inventory,
  rather than a cut list retiring the rest. The synthesized OpenAPI export names operations that share a
  name in time linear in their number, with the same names as before.

- **The tracker URL (`ticket_base_url`) is refused when it carries a user name or a token**
  (`https://user:…@host`), as a forge connection's address already was: the token has its own field,
  which encrypts it ([ticketing](../integrations/ticketing.md#configuring)).

- **A name a forge returns or a person types no longer changes which forge API endpoint is called.** The
  discovery, the change-review readings and the connection check encode every project, owner, repository,
  branch and merge-request number as one path segment, slashes included, and refuse one made only of dots,
  which then reads as unknown or unreadable, in words.
- **A report's document downloaded by the platform governor is sent to the SIEM as `VECTI-SEC-032`**, the
  export's SHA-256 first, the action `REPORT_DOWNLOADED` and the target the run: the governor may not take a
  project's export, and a document is that export rendered. Anybody else's download stays audited only, as a
  copy of an export already signalled when the plugin received it
  ([SIEM](../integrations/siem.md), [report plugins](../administration/report-plugins.md#requesting-a-report)).
- **The `Dockerfile`, `Dockerfile.agent` and `Dockerfile.cli` name their base images by digest**
  (`image:tag@sha256:…`, the multi-architecture index), so one file builds the same bases until a reviewed
  update moves them; the `dockerfile-policy` check refuses a base image named by tag alone, by a digest
  that is not a whole sha256, or under a stage name of its own line. The images published with Jib were
  already pinned.
- **A record naming both a repository and an image is its repository's on every read of a restricted
  reader**, as it already was in the scan history: the dashboard's recent scans, the gate verdict register,
  the exceptions register, the issues list and the figures built on it, and the blast radius no longer
  show it — nor its repository's name, nor count it, nor page through it — to a reader granted the image
  and not the repository. A reader granted both sees it once, where the recent scans listed it twice, and
  the blast radius counts it as one target. Vectispire does not write such records today; a database
  restored or edited by hand may hold them, and so may the issues of an installation that ran 0.9.0 or
  earlier, whose issue synchronisation copied both columns of the scan it read.

### Fixed {#fixed-0111}

- **A scanner report that is corrupt or missing no longer resolves the target's issues.** A secrets
  report that was not JSON, not a list of findings, truncated, or not written at all was read as "no
  secrets", and every secret issue of the repository was resolved, its triage with it; the same held for
  a source-analysis report without its results, a matcher report without its matches, an IaC report of
  an unknown shape, and a cataloguer output that is not an SBOM, which resolved every licence and
  end-of-life issue. Each is now a failed step, named on the scan, and leaves those issues as they were.
  A gitleaks image of your own that writes no report on a clean tree (v8.2.0 does; v8.5.0 and later
  write an empty list) now fails its secrets step instead of passing. Upgrade remote agents too: an agent
  of 0.11.0 still reads such a report as clean, and only its SBOM is checked again by the control plane.
- **The Helm chart passes the mail relay and the public address to the control plane.** It passed
  neither, so a Kubernetes installation could send no e-mail at all — no alert, no weekly digest, no
  checklist reminder — and its links had no address. New values `mail.*`, `secrets.mailPassword` and
  `publicUrl`, which defaults to `https://<ingress.host>`; without `mail.host` nothing changes.
- **Headings, paragraphs, links and cards follow the sizes and spacing their screens give them**; the
  template's global styles had overridden them. French documentation screenshots show date fields as
  dd/mm/yyyy.
- **Two control-plane instances starting together on an empty database create one first account**; one
  used to fail its start, or, with different `VECTISPIRE_BOOTSTRAP_USERNAME`s, a second SUPERUSER was
  created.
- **A bulk triage reads its issues in one statement and is checked and written in one transaction**; an
  issue changed by a scan or a person in between refuses the whole batch with 409
  `issue-changed-meanwhile`. The SCIM group listing no longer runs one query per team.
- **Exported CSAF, OpenVEX and CycloneDX documents, the evidence bundle and SIEM events are dated by the
  control plane's clock**, at the microsecond precision it stores.
- **The synthesized OpenAPI export of a repository's discovered endpoints is valid JSON whatever its paths
  and summaries contain**, with one operation per method, and a handler for any method expanded to the
  methods the path does not declare.
- **When a panel cannot load, it now says so and shows the server's reason**, instead of staying empty —
  the dashboard, SBOM comparison, agents, attestation, history, audit log and compliance.
- **The repository and image lists refresh in the background while a scan runs**, without flashing and
  without erasing an error; they are paged by 20, and the current page is kept across refreshes.
- **On the gate policies screen, an override whose target has no name shows its kind in the reader's
  language** ("Repository #12").
- **On the OWASP page, the scope picker and the report's repository picker are announced by their labels**
  ("Scope", "Repository") to a screen reader, on the grid and on the weekly view, rather than by the value
  they show.
- **The `/error` page, which no screen led to, is gone**; the address now shows the page-not-found screen.
- **A link to one identifier opens the issues of that identifier and no others**: a CVE in the remediation
  plan, and an identifier several issues share in an OWASP report, opened the list with a search, so
  `CVE-2021-4428` also listed `CVE-2021-44228`. The list shows the identifier as a chip that takes it off
  ([findings](../guide/issues.md#filters-worth-knowing)).
- **An OWASP report counts the issues behind a cited identifier as the list its link opens lists them**,
  case aside: an identifier two scanners wrote in two cases counted one, and its link led to that issue
  alone while the list showed both.
- **The EPSS ranking names a repository registered without a name by its address** (`corp/ledger`), as
  every other screen does: its rows showed an empty target.
- **A high-impact fix no version fixes says "no fixed version published" on the dashboard**, as the
  remediation plan already did, instead of an arrow pointing at nothing. The OpenAPI document now
  declares `HighImpactFix.recommendedVersion` as `string` or `null`, which is what the server has sent
  since the field stopped carrying "latest-patch"; the response itself is unchanged.

## 0.11.0 — 2026-10-25

0.11.0 grades a target by what is open rather than by its worst finding, scans every target weekly,
refuses at the gate a target nothing has examined, discovers and imports repositories from a forge,
produces reports through signed plugins, and installs on Kubernetes with a Helm chart. Three release
candidates preceded it — `v0.11.0-rc.1`, `rc.2` and `rc.3`, tagged on 2026-10-06, 2026-10-12 and
2026-10-13. What follows is against 0.10.0; 0.10.x is no longer supported ([security policy](https://github.com/asmolabs/vectispire/blob/main/SECURITY.md#supported-versions)).

### Before you upgrade

Each point is written out in full below; this is what to do before the new image starts. The first list
is for every installation coming from 0.10.0; one running `v0.11.0-rc.1` reads it too, then the second.

- **Back up the database.** Migrations V65 to V90 run at startup and have no way back: going back to
  0.10.0 means restoring that backup and the previous image digest
  ([backup and restore](https://github.com/asmolabs/vectispire/blob/main/docs/en/BACKUP_AND_RESTORE.md)).
- **Update every `delegated` agent with the control plane.** Credentials are now sealed bound to what
  they carry (`sealed:v2:`), and an agent older than this release — `v0.11.0-rc.1` included — is handed
  none: its sealing key is refused, and its scans of repositories carrying a key or a token wait for an
  executor that can run them
  ([agents](../administration/agents.md#before-delegating-credentials-pin-the-signing-key)).
- **With the composition's `with-agent` or `sso` profile, complete `.env`.** Declare `VECTISPIRE_AGENT_TOKEN`
  and `VECTISPIRE_AGENT_SIGNING_KEY` (empty if unused) — the agent no longer starts without both lines — and set
  `KEYCLOAK_ADMIN_PASSWORD`, which no longer defaults to `admin` (*Agent credentials and the evaluation
  Keycloak*, below).
- **A pipeline that gates a target not yet scanned now fails.** So does one gating a target whose last
  scan failed. Scan first and wait for the scan to complete, then gate; look on the Security overview for
  targets marked never scanned or last scan failed before the upgrade, since each of their pipelines turns
  red (*The gate refuses a target nobody examined*, below).
- **Check who writes the settings that changed hands.** `notification_allow_private_url`, `ticket_project`
  and `ticket_user` are an administrator's now, `evidence_retention_days` the platform governor's, and the
  statement of applicability (`GET /api/v1/compliance/soa`) requires governance read. Stored values are
  kept; a script writing these through `PUT /api/v1/settings` with a CISO's key, or reading the statement
  without governance read, receives 403. A GitHub `ticket_project` stored as anything but
  `owner/repository` is refused at the next ticket: correct it (*Three settings a CISO could change are no
  longer theirs* and *Four authorization gaps closed*, below).
- **Tell the teams their grades will drop.** The score formula counts mediums, lows and every further
  issue; nothing in their repositories changed. A check reading the badge's letter or the API's `score`
  will see it drop, and one reading `score` or `grade` on `GET /api/v1/scorecards/global` finds neither:
  the portfolio has no single grade any more (*Score formula*, below).
- **Tell the SOC that `VECTI-SEC-030` now carries the late issue's severity.** It was a fixed 6, under the
  default minimum, so no breach reached the SOC; with the default, critical and high breaches now arrive,
  and a rule matching them on severity 6 stops matching — match the signature (*Other changes*, below).
- **Expect every unscheduled target to be rescanned weekly.** All of them move to the installation's
  default interval at the upgrade, spread across the week. Size the workers or agents for it, set the
  targets meant to stay manual to **manual only**, or set `scan_default_interval_days` to `0` to keep the
  old behaviour everywhere. A script that switched rescans off by sending an interval of `0` must send
  `scanManualOnly: true`: `0` now means the default (*Every target without a schedule is now scanned
  weekly*, below).
- **On MySQL, start the server with `--max-allowed-packet=160M`.** At the default 64 MiB a report's export
  is kept up to about 32 MiB and its document about 31 MiB; the shipped composition now sets it
  ([report plugins](../administration/report-plugins.md)).
- **An integration creating repositories unconditionally must read 409 as "already there".** A repository
  target is filed once (*A repository target is filed once*, below).
- **Read the approval queue for requests a tracker's refusal put there.** Until 0.11.0 a ticket closed
  as *Won't Fix*, *Declined*, *Rejected*, *Risk Accepted*, *Withdrawn* or GitHub's *not planned* was
  queued as `not_affected` with `inline_mitigations_already_exist`, and those requests stay as they are.
  List the issues in `pending_approval` that a webhook queued — `select id, triaged_by, triage_comment from
  t_issue where triage_status = 'pending_approval' and triaged_by like '%_webhook'` — and turn down those
  that came from a refusal: decide them as *Will not fix — risk accepted*, with a review date, if that is
  what they are. Nothing converts them for you: only a person can tell a refusal from a false positive in the
  comment. A request queued from now on is granted as asked: approving it with another settling status,
  by hand or by script, answers 409 `triage-approval-differs` (*Will not fix — risk accepted*, below).
- **Re-import the rule catalogue if your active set came from it with `generic`.** That set keeps the
  rules that duplicate gitleaks, and each leaked key its *SAST* twin, until the catalogue is imported again
  and the new set activated; the activation counts, by rule, the open issues those rules leave behind
  before it goes ahead ([rule sets](../administration/rule-sets.md#from-the-upstream-catalogue)).
- **Clear the change-password flag of the accounts the SCIM directory created.** They keep it after the
  upgrade and are held on the change-password screen after a single sign-on; the audit log names them
  (`USER_CREATED`, "SCIM provisioned account: …"), and `update t_user set must_change_password = false
  where username = '…'` clears it for each. The directory no longer binds an existing privileged account to
  an identity-provider subject unless `VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS=true` — and never one with
  a local second factor ([single sign-on](../administration/sso.md)).
- **Tell administrators that changing their own password revokes the API keys they issued.** A pipeline
  key one of them owns stops working at the change: issue a new one.

From `v0.11.0-rc.1`, in addition:

- **Migrations V84 to V90 run** — V83 and V85 are not used; the backup above applies. From
  `v0.11.0-rc.2`, V89 and V90 run. From `v0.11.0-rc.3`, no migration runs.
- **Helm chart with in-cluster agents: complete the values, or `helm upgrade` refuses to render.** Add
  `ports` to each `agents.networkPolicy.allowTo` entry — `[{port: 443}]` for the ingress controller; give
  the agents a node selector (or a required node affinity) and tolerations of their own, or set
  `agents.acknowledgeSharedNodes`; and make `agents.controlPlaneUrl` `https://`
  ([installation](../getting-started/installation.md#kubernetes); *An in-cluster agent's way back to the
  Ingress*, below).
- **Do not rely on the `.sig` in a report package a release candidate produced**: it was made with the
  platform's key over bytes a plugin wrote (*A report plugin's file is no longer signed raw*, below). And
  the report documents produced before this release recorded no targets: they are read only by somebody
  who sees everything.

From `v0.11.0-rc.3`, two changes can refuse what rc.3 accepted:

- **A forge import refuses a repository whose clone URL is not on the connection's host.** Where the
  forge's SSH clones go through another host than its web address, import over HTTPS, or the preview
  lists those repositories as refused (*A forge import clones only from its connection's host*, below).
- **In a pod, a destination an administrator sets is refused ports 6443 and 10250 on every address.** A
  forge, webhook, AI server or SIEM collector reached on one of them stops answering (*Kubernetes: in a
  pod…*, below).

And the composition now names MySQL and Keycloak by digest — the servers `mysql:8` and `26.0` resolved to,
pulled once; read the entry before starting it on a host that held an older `mysql:8` (*The composition names
its MySQL and Keycloak by digest*, below).

### Changes an integration can see

#### Score formula (0.11.0)

**Grades drop because mediums, lows and every further issue now count — not because a project got
worse. Nothing in your repositories changed.** The scorecard's formula is replaced, everywhere at once
— the cards, the project and solution scorecards, the dashboard's ranking and the public badge —
([decision 0036](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0036-the-posture-score-formula.md),
[how it is computed](../guide/repositories.md#how-the-scorecard-grade-is-computed)).

- **The score is `100 × e^(−risk points / 55)`, rounded and never below 1**, over **risk points** that
  weigh what is open: 25 an actively exploited issue (CISA KEV, whatever its severity, counted in that
  class only), 10 a critical, 4 a high, 0.5 a medium, 0.125 a low, 4 a disallowed licence. **Any exploited
  issue caps the score at 54 (D).** There is no longer a bonus for a completed scan. The bands do not
  change. The old formula — a hundred less 25 per KEV on top of its severity, 8 per critical, 4 per high,
  5 per licence, plus 5 for a scan — reached 0 at twenty-seven highs and read fifty or five hundred
  mediums at 100, A+. Some figures, old → new: one critical 97 A+ → 83 B; one exploited critical 72 B →
  54 D; fifty mediums 100 A+ → 63 C; one disallowed licence 100 A+ → 93 A; twenty-seven highs 0 F → 14 F.
  On the eleven seeded targets of the comparison, eight change grade and none rises.
- **A new field, `riskPoints`**, on `GET /api/v1/scorecards/repositories/{id}` and `…/containers/{id}`,
  on the `scorecard` of `GET /api/v1/projects/{id}/compliance` and `…/solutions/{id}/compliance`, and on
  each row of the maturity ranking (`GET /api/v1/dashboard/posture-analytics`, `targetScoreboard[].riskPoints`)
  — `null` exactly when the score is. Signed-in routes only.
- **The public badge (`GET /api/v1/scorecards/badges/{token}.svg`) keeps its look and shows the letter
  alone** — it may change letter and colour on its next render with nobody having touched the
  repository, and never shows the risk points: they would tell anyone reading the README how much is
  open, and when that moves.
- **A project or a solution is graded by its weakest link**: its score is the lowest score among the
  scanned targets of it you see, each as its own card computes it, held at the scanned share as before,
  and the scorecard names that target in a new field, `weakestTarget` (kind, id, name, its own score,
  grade and risk points). It used to be the formula over the scope's summed backlog, which graded a
  scope lower the more targets it held. Its `riskPoints` are the whole scope's open backlog, each issue
  and licence once.
- **A scope's `licenseViolationCount` can fall.** A project or a solution filing both an image and a
  repository that one scan named counted that scan's disallowed licences twice; each is counted once
  now, as each target's own card already did.
- **`GET /api/v1/scorecards/global` changes shape: the portfolio has no single grade.** A grade over a
  whole estate is crushed by its size or is the worst target's grade under another name. The response
  is now `grades` — every grade, `NO_DATA` included, with how many of the targets you see read it —,
  `weakestTarget` (`null` when none is scanned), `riskPoints`, `totalTargets`, `observedTargets` and the
  open counts (`openCriticalCount`, `openHighCount`, `openKevCount`, `overdueCount`,
  `licenseViolationCount`). **`score`, `grade`, `targetId`, `targetKind`, `targetName`, `hasAttestation`
  and `recommendations` are gone**, rather than kept with a meaning they no longer have: an integration
  thresholding the global `score` must move to the distribution or the weakest target. The dashboard
  shows the same three figures.
- **The ranking breaks ties on the risk points**, the fewer first, where it kept the listing order:
  inside F every score is held at 1, and at 54 the exploited cap holds many.
- **`GET /api/v1/dashboard/trends` gains `score_formula_changed_on`**, the day (ISO, UTC) this
  installation's grades changed formula — the day it was upgraded, written by migration V69 when the
  installation already held a completed scan; `null` on a fresh one. The dashboard's trend chart draws a
  dated line there, and says it in words under the chart.
- **Nothing else reads the grade.** The gate, SIEM events, notifications, tickets and the exports
  (SARIF, VEX, CSAF, CycloneDX) are unchanged. A check of yours that reads the badge's letter or the
  API's `score` — "no worse than B" — will see it drop.

#### Every target without a schedule is now scanned weekly (0.11.0)

**A repository or an image with neither a scan interval nor a cron expression used to be scanned only
when somebody asked — and that is what every target added through the forms got. It is now rescanned
on the installation's default interval, seven days unless an administrator changes it.** To keep a
target as it was, set it to **manual only**. Targets somebody deliberately left unscheduled cannot be
told apart from the ones nobody scheduled, so all of them move to the default at the upgrade.

- **A new setting, `scan_default_interval_days`** (*Settings › Scanners › Scheduling*, default `7`,
  `0` for no default — the old behaviour, for every target at once)
  ([how](../administration/settings.md#default-rescan-interval)).
- **The rounds are spread over the week.** Each target under the default has its own moment in the
  interval, derived from its kind and identifier, and keeps it from week to week: a thousand targets
  come a handful an hour, never all at once. Migration V70 records the upgrade as their last scheduled
  round, so the first round falls in the week after the upgrade rather than in its first minute —
  `lastScheduledScanAt` of those targets reads as the upgrade until then. A target's own interval or cron
  expression behaves exactly as before.
- **New fields on `GET /api/v1/repositories` and `GET /api/v1/containers`**, and on what their create and
  update return: `scanManualOnly` (boolean) and `schedule`, the schedule in force as the server decides it
  — `mode` (`manual`, `cron`, `interval` or `default`) and `intervalMinutes` (the interval it runs at under
  `interval` and `default`; `null` for a cron expression, for manual only and for `default` when the
  installation has none). Read `schedule` rather than working the precedence out from the other fields.
- **`scanManualOnly` on `POST`/`PATCH /api/v1/repositories` and `/api/v1/containers`.** `true` clears the
  interval and the expression; sent beside a positive interval or an expression it is refused (400); an
  update naming an interval or an expression without it leaves manual only. **An interval of `0` now
  means "not set" — the default — and no longer "manual only"**, and is stored as `null`
  (`scanIntervalMinutes` reads back `null`, not `0`). A negative interval is refused (400). A script that
  switched rescans off by sending `0` must send `scanManualOnly: true`.
- **A scheduled round is skipped while a scan of the target is running**, as it was while one was
  waiting. The *Scan* button is unchanged.
- **A dependency-analysis checklist rule asking for a matching schedule counts the default**: a
  repository with no schedule of its own, under a weekly default, now matches a seven-day maximum age;
  one set to manual only never does.

#### A repository target is filed once (0.11.0)

**Adding a repository that is already a target — the same repository, on the same branch and sub-path —
is refused, and so is an edit that would make one target another's twin.** Two URLs name the same
repository once the scheme, the user part, the port, the case, a trailing `.git` and trailing slashes are
set aside: `git@gitlab.example.org:Team/API.git` and `https://gitlab.example.org/team/api` are one
([the rule and its limits](../guide/repositories.md#filed-once)). Another directory of a monorepo, or
another branch, is another target and is accepted as before.

- **`POST /api/v1/repositories` and `PATCH /api/v1/repositories/{id}` answer 409** with the type
  `urn:vectispire:problem:target-already-registered`. When the caller sees the existing target, the
  problem carries its id as `existingRepositoryId` and the `detail` names it; otherwise neither — the
  refusal says the target exists and nothing of which one. A script that registers repositories
  unconditionally must treat this 409 as "already there".
- **The database enforces it** (migration V73, a unique index on a hash of the three parts): two
  creations racing past the check end in one target and one 409, on PostgreSQL and MySQL.
- **Nothing is deleted at the upgrade.** Targets already filed twice keep working, are scanned and are
  editable; the oldest of each pair is the one a new filing is compared with. **A new route, `GET
  /api/v1/repositories/duplicates`** (administrators), lists them, grouped, oldest first, each target in
  the shape of the repository list, to [merge by hand](../guide/repositories.md#filed-twice-before-this-release).
- **Until the first maintenance turn after the upgrade** (thirty seconds after the start, then hourly),
  targets registered before it are not yet compared, and a duplicate of one of them is accepted — and
  then listed by the route above.

#### The gate refuses a target nobody examined (0.11.0)

**`POST /api/v1/gate` answered `passed: true` for a target that had never been scanned**: its backlog was
empty, and an empty backlog passes every policy — while the Security overview called the same target
never scanned. It now fails, closed, as the overview always said it should
([the rule](../integrations/ci-gate.md#a-target-nobody-examined-never-passes)).

- **A new violation rule, `observation`**, beside `kev`, `severity` and `coverage`: `passed: false`,
  HTTP 200 as for any refusal, no `issueId`, `identifier`, `severity` or `package`, and a `reason` naming
  the case — no scan of the target has completed (never scanned, or only scans still pending or running),
  or the last scan that finished failed. It comes first in `violations`. A client switching on `rule`
  meets a fourth value.
- **No policy flag and no request field relaxes it.** `include_triaged`, `fixable_only` and the
  threshold still narrow the findings considered, and this rule considers none.
- **The verdict rests on the newest *finished* scan.** A scan still pending or running is not an
  examination yet: a target re-scanned on a schedule keeps the verdict of its previous scan while the
  next one runs, and a target whose first scan is still running fails.
- **Recorded and signalled like any refusal**: a row in the verdict register, counted in its refusal
  rate, and a `SECURITY_GATE_FAILED` event to the SIEM.
- **The Security overview and everything built on it agree with the endpoint.** A never-scanned or
  last-scan-failed target is now *failing* there (`passed: false`, the same violation), so `failingCount`
  counts it — on `GET /api/v1/security/overview`, the dashboard's failing targets and the weekly posture
  report — and the posture PDF reads it as failing. The `observation` field and the never-scanned and
  last-scan-failed counts are unchanged; compliance figures already left these targets out of the passing
  ones and do not move.
- **The gate script, the GitHub action and the GitLab template are unchanged**: they already exit 1 on
  `passed: false`, and print the violation's reason.

#### Will not fix — risk accepted (0.11.0)

**A fifth triage status, `will_not_fix`: the vulnerability applies, and the team decided not to fix it.**
An accepted risk had no status of its own and was recorded as `not_affected`, with a justification picked
from a list in which none is true of an exposed product — and signed into the VEX documents as such
([decision 0041](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0041-will-not-fix-is-not-not-affected.md), [accepting a risk](../guide/issues.md#accepting-a-risk)).

- **`POST /api/v1/issues/{id}/triage` and `POST /api/v1/issues/triage` accept `will_not_fix`.** It
  **requires** `expires_in_days` (1–3650), its review date, and **refuses** a `justification` (400): every
  VEX justification says why a product is not exposed. It settles like `not_affected` and `fixed` — it
  stops failing the gate and leaves the risk figures — so it goes through four-eyes like them, and lapses
  back to `under_review` at its review date. `GET /api/v1/issues?triage_status=will_not_fix` filters by
  it. A client switching on `triageStatus` meets a new value.
- **It is an exception.** `GET /api/v1/exceptions` lists it, counts it in `granted`, and it is reviewed
  — confirmed, extended or revoked — like a clearance.
- **The VEX documents say the product is exposed.** CycloneDX `exploitable` with the response
  `will_not_fix`, OpenVEX `affected` with the action statement "Will not fix: …", CSAF `known_affected`
  with a `no_fix_planned` remediation. SARIF marks it suppressed, as the other settled statuses.
- **Every VEX format now reads a triage through one table**
  ([how a triage reads in VEX](../guide/exports.md#how-a-triage-reads-in-vex)): `pending_approval` is
  *under investigation* everywhere, a `not_affected` without a justification is *under investigation*
  rather than given one, a resolved issue is `fixed`, and CycloneDX justifications are spelled in
  CycloneDX's vocabulary (`code_not_present`, `code_not_reachable`, `requires_environment`,
  `protected_by_mitigating_control`). A consumer comparing documents before and after the upgrade sees
  statements change on issues nobody touched: those are the fixes below.
- **The ticket webhook proposes `will_not_fix` for a refusal** — Jira *Won't Fix*, *Declined*,
  *Rejected*; ServiceNow *Won't Fix*, *Risk Accepted*, *Withdrawn*; GitHub *not planned*; GitLab
  *wontfix* — with no justification and a proposed review date ninety days out, which the approver
  replaces with theirs. A refusal was queued as `not_affected` with `inline_mitigations_already_exist`, a
  mitigation the tracker never mentioned, which the signed documents would have carried once approved; and
  GitHub's *not planned*, its only way to close without completing, which says nothing about reachability,
  as `not_affected` with `vulnerable_code_not_in_execute_path`. Only an explicit false positive is still
  proposed as `not_affected` ([the inbound webhook](../integrations/ticketing.md#inbound-webhook)).
- **A request awaiting approval says what it asks for, and is granted as asked.** A request kept its
  justification, comment and review date and dropped its status, and the approver chose one: a tracker's
  *Won't Fix* could be granted as `not_affected`, and the signed VEX then said "not exposed". The request
  now keeps its status (migration V88). Every issue shape (`GET /api/v1/issues`, `GET /api/v1/issues/{id}`,
  a triage's answer) gains `triageRequestedStatus` — `not_affected`, `will_not_fix` or `fixed` while
  `triageStatus` is `pending_approval`, null otherwise — and `GET /api/v1/exceptions` gains
  `requested_status` on each entry. Approving with another settling status answers **409** with the type
  `urn:vectispire:problem:triage-approval-differs` and the member `requestedStatus`; an approver who
  disagrees turns the request down (`under_review` or `affected`) and decides after
  ([granted as asked, or turned down](../administration/four-eyes.md#granted-as-asked-or-turned-down)).
  The triage dialog opens on the requested status and the proposed review date, which it used to empty.
  Requests queued before the upgrade recorded no status, and are granted as the approver chooses.
- **A webhook no longer moves an issue a person settled** (`not_affected`, `will_not_fix`, `fixed`). The
  tracker's word is recorded in the audit log; when it contradicts the decision, the entry is
  `TRIAGE_CONTRADICTED_BY_TRACKER`, sent to the SIEM as `VECTI-SEC-037`
  ([catalogue](../integrations/siem.md#event-catalogue)).
- **The four-eyes setting's description** now names the three statuses it covers: `NOT_AFFECTED`,
  `WILL_NOT_FIX` or `FIXED`.

#### Other changes

- **The ticket webhook syncs every issue carrying the ticket, and answers `issueIds`.** A reference on
  two issues — one ticket attached to several findings, or a GitLab or GitHub number stored with and
  without its `#` — made `POST /api/v1/tickets/webhook/{provider}` answer `500` at every delivery. Every
  such issue is now synced, and the answer gains `issueIds`, every issue synced, oldest first; `issueId`
  stays, the first of them
  ([inbound webhook](../integrations/ticketing.md#inbound-webhook)).
- **SCIM answers an unsupported filter `400 invalidFilter`, no longer every account.** `GET /scim/v2/Users`
  evaluates `userName eq "…"` and `externalId eq "…"`; any other filter — `emails[value eq "…"]`, an `and`,
  `co`, an unquoted value — returned the whole list, which a directory looking an account up before creating
  it read as its match. It now answers `400` in SCIM's error schema with `scimType: invalidFilter`
  (RFC 7644 §3.4.2.2). A directory sending only those two filters, or none, sees no difference
  ([single sign-on](../administration/sso.md#provisioning-from-the-directory-scim)).
- **A triage can answer 409 `issue-changed-meanwhile`.** `POST /api/v1/issues/{id}/triage`,
  `POST /api/v1/issues/triage` and `POST /api/v1/exceptions/{issueId}/reviews` refuse a decision when a scan
  or another decision wrote the issue between the request's read and its write — the problem's `type` is
  `urn:vectispire:problem:issue-changed-meanwhile`, and nothing is recorded. Read the issue again and repeat
  the decision (*A triage made while a scan ran is no longer lost*, below).
- **`VECTI-SEC-030` (remediation deadline passed) is as severe as the late issue**: CEF severity 8 for
  a critical issue, 7 for a high, 5 for a medium, 3 for a low — in the CEF header and in the syslog
  priority, and the minimum severity is compared with that. It was a fixed 6, under the default minimum
  (High), so with the factory configuration no breach reached the SOC, not even a critical one's. With
  the default, critical and high breaches now arrive; Medium lets medium ones through too. **A SOC rule
  matching these alerts on severity 6 must adapt** — match `VECTI-SEC-030` on the signature, and read
  the severity as the issue's. An event already queued at the upgrade leaves at 6, as it was raised —
  [SIEM export](../integrations/siem.md#event-catalogue).
- **No request is retried behind its caller's back any more.** The HTTP client every outbound call goes
  through sent a GET again after a 429 or a 503, sleeping whatever `Retry-After` said, and after a dropped
  connection; a webhook, a ticket, a model review or a catalogue download that failed once now fails once,
  and a caller that retries says so.
- **The CLI is a release asset, signed like the gate script.** `vectispire-cli.sh` is attached to the
  release with its Sigstore bundle, `vectispire-cli.sh.cosign.bundle`, signed by `release.yml` at the
  tag and verified with the same `cosign verify-blob` command as the jar; the release notes print its
  SHA-256. The snippets of the **CI/CD** dialog on *Repositories* and of
  [`CI_CD_INTEGRATION`](https://github.com/asmolabs/vectispire/blob/main/docs/en/CI_CD_INTEGRATION.md#-getting-the-cli)
  used to download `scripts/vectispire-cli.sh` from the repository's raw URL at the tag and run it
  unchecked; they now download the asset, compare its SHA-256 with the one they pin, and stop the job
  on any other file. A pipeline copied from an earlier snippet keeps working, unchecked, until it is
  replaced — 0.10.0 and earlier carry no CLI asset.
- **Publishing a checklist template version can answer 409 `checklist-template-unrenderable`.**
  `POST /api/v1/checklist-templates/{slug}/versions/{ordinal}/publish` fills the workbook in once, as a
  sign-off would, and refuses a workbook no sign-off could be written into; the problem's `cells` member
  names each cell at fault (`cell`, `kind` — `shared` or `array` — and `range`). See *Fixed* below.
  **Opening a project checklist, or moving one to another version, can answer 409
  `checklist-version-unrenderable`** — `POST /api/v1/projects/{id}/checklists` runs the same trial on the
  version opened on or moved to, and refuses one published earlier that fails it, with the same `cells`
  member; nothing is stored or recorded. The version moved from is never tried.
  `GET /api/v1/projects/{id}/checklists/offered` still lists such a version, with a new member,
  `unrenderable` — the trial's `detail` and the same `cells` — which is null on every other version.
- **A checklist's automatic answers arrive within a minute of a scan or a report, not at once.** A
  completed scan, or an accepted SARIF, coverage or test report, queues them with its own results, and
  the scheduler's next relay gives them, retrying if answering fails. They used to be given just after
  the commit, and a server stopping in between left the lines unanswered until the next scan. A script
  that reads a checklist right after uploading a report should wait for the relay — opening, moving or
  reopening a revision still answers at once.
- **A SIEM event an audit entry signals, and `SECURITY_GATE_FAILED`, are queued with what caused them.**
  They were queued just after, in a transaction of their own, and a stop between the two lost them.
  If the two cannot be written together, the entry or the verdict is still written and the event queued
  right after it, as before; the server logs a warning when that happens.
- **An agent's `AGENT_RESULT_SUBMITTED` audit entry is written up to a minute after the result**, from
  the outbox, instead of just after it — and is no longer lost when the server stops in between. The
  entry's timestamp is when it is written; the moment the result was accepted is in its description
  ("… at 2026-…"), with the delivery's id.
- **The OWASP report is in the menu's *Security* section**, after *Attack paths*, no longer under
  *Compliance & evidence*: it reads the findings, as the Security screens do. Same page, same access.
- **The OWASP report carries what its screen links with** (`GET` and `POST
  /api/v1/repositories/{id}/owasp-review`). A `CATEGORY` block gains `category`, the Top 10:2021 code its
  heading names (`A01`…`A10`; `null` on every other block). `categoryFindings` gives all ten codes, a zero
  included, each with the number of the repository's open issues of unsettled triage placed in the
  category — the `total` of `GET /api/v1/issues?repository_id=…&owasp_category=…&unsettled=true` for the
  same caller, now, not at the reviewed scan. `issueLinks` maps each identifier of a finding the model was
  shown to the repository's open issues carrying exactly that identifier now (`issueId` when there is
  one, `null` when there are several; `count`); an identifier no open issue carries is left out, and one
  the report's prose cites without the model having been shown it is never there. A report written
  before this release recorded no identifier set and reads `issueLinks: null`. Migration V84 adds
  `t_ai_review_result.evidence_identifiers`.
- **A checklist rule has a sixth kind, `component_present`, and a measurement a new reason,
  `inventory_absent`.** `kind` on the rules route and in `boundRule`, `ruleKind` on a measurement, may read
  `component_present`; its `components` carry a `purlPrefix` and no `versions`. A `component_versions`
  entry may be a Maven range (`[1.17,2.0)`). A client that switches over `kind` or `reason` should handle
  the new tokens; one that does not still reads a rule and no data. Every rule bound before keeps its
  canonical form and its content digest ([Components](../administration/checklist-templates.md#components-presence-versions-and-ranges)).
- **A `component_versions` line no longer fails on a scan whose SBOM the retention purged.** It failed with
  "its newest analysed scan stored no SBOM" — and Vectispire answered *no* — although the inventory the
  scan left still listed every package. It now reads that inventory, as `component_present` does, and an
  empty one beside a purged payload is no data, `inventory_absent`, which withdraws the automatic *no*.
  `dependency_analysis` still requires the SBOM kept: that is what it measures.
- **A checklist rule has a seventh kind, `change_review`, and a measurement four more reasons and a source.**
  A rule's `kind` may read `change_review`, with `minimumApprovals`, `windowDays` and an optional `branch`
  on `ChecklistRuleForm` (its share is `minimumRatio`, as coverage's minimum is); a `reason` may read
  `forge_unlinked`, `forge_unreadable`, `review_incomplete` or `no_change_merged`, a repository's
  `status` the same, and its `source` `forge_review`. Only on a line bound to the new kind; a client that
  switches over these vocabularies exhaustively needs the new members.
- **A test rule may name several suite patterns, `suitePatterns`, each of which must be met** — unit **and**
  functional tests on one line ([the rule kinds](../administration/checklist-templates.md)). `ChecklistRuleForm`
  gains `suitePatterns` (2 to 10 globs), stated instead of `suitePattern`, never beside it; each pattern is
  judged on its own suites, against the same `minimumTests`. A rule with one pattern is written `suitePattern`
  exactly as before — its canonical form and its digest unchanged, so no bound line is marked changed.
- **A coverage import answers `packagesState`**, and a checklist measurement has three more reasons.
  `POST` and `GET /api/v1/repositories/{id}/coverage-imports` carry `packagesState` — `kept`, `too_many`,
  `path_refused`, `inconsistent`, or `null` for an import accepted before this version — and a rule's
  `reason` may read `packages_unrecorded`, `packages_not_kept` or `scope_matches_nothing`, only on a
  coverage line [scoped to packages](../administration/checklist-templates.md#coverage-over-a-scope-of-packages).
  A client that switches over `reason` should handle them; one that does not still reads no data. A
  rule's form (`boundRule`, the rules route) gains an optional `scope`; a rule without one keeps its
  canonical form and its content digest. Schema V71 adds a column and a table, nothing to do.
- **The project export is schema 1.1**: each `inventory.components[]` gains `sources` — `build`, `scanner`
  or both, who listed the component across its targets. An optional field, by the schema's own rule; a
  plugin written for 1.0 reads 1.1 as it read 1.0. `GET /api/v1/inventory/search` occurrences gain
  `source` (`scanner`, `build`, `both`) and `scannerVersion`, and the project's consolidated components
  (`GET /api/v1/projects/{id}/components`) `sources`. A source's `kinds` may now hold `sbom`; a client
  listing them should show a kind it does not know as itself, as the screen does.
- **A plugin refusal has a third reason, `registry_authentication_required`**, and a checklist
  measurement a matching reason, `plugin_registry_authentication_required`: the plugin's image declares
  a signer, and its registry would not let the signature be read. A client that switches over
  `refusal` or over a measurement's `reason` should handle the new token; one that does not know it
  still reads a refusal.
- **An issue's triage history gains entries of origin `reopen`**, on `GET /api/v1/issues/{id}`
  (`decisions`) and in a target's history (`GET /api/v1/history/repositories/{id}`), with a new field,
  `previousResolvedAt` — null on every other entry. Their `actor` is null, as on an `expiry`. The history
  CSV gains a last column, `decision_previous_resolved_at`; a target's `decisions` count leaves reopenings
  out.

### New

- **Kubernetes: a Helm chart** in `deploy/helm/vectispire/`
  ([installation](../getting-started/installation.md#kubernetes),
  [decision 0038](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0038-deploying-on-kubernetes.md)).
  - **What it runs.** The control plane by digest, against an external MySQL, with its secrets as files,
    a read-only root, `Recreate` upgrades and an Ingress. It runs no container: every scan goes to an
    agent, and report plugins answer `409 report-executor-unavailable` on Kubernetes for now.
  - **Where agents run.** Outside the cluster on a Docker host (recommended, nothing deployed by the
    chart), or, opt-in, in the cluster as pods with a privileged `docker:dind` sidecar on nodes of their
    own. The rootless variant renders only when acknowledged, because it does not scan.
  - **In one namespace you were given.** Nothing the chart renders is cluster-wide. Agents can stay in
    the release's namespace (`agents.namespace: ""`, `agents.createNamespace: false`); their privileged
    pod is then admitted only if that namespace's Pod Security level allows it.
  - **What it refuses to render.** `trustedProxies` without `networkPolicy.enabled`, since any pod could
    otherwise call the pod directly and name any client address; agents without a pinned signing key,
    with nothing in `agents.networkPolicy.excludeCidrs` or with that policy turned off, without a node selector and a toleration of
    their own, or with a `controlPlaneUrl` that is not `https://`. Each has an explicit acknowledgement
    where a deployment needs it, but HTTPS. It also keeps the control plane off the node of every agent,
    of any release in any namespace, with a required anti-affinity, and excludes the cloud metadata
    addresses — `169.254.0.0/16` and those outside it — from the agents' egress whatever the list says.
  - **Checked in CI** for each of these shapes, and that the single-namespace ones render nothing
    outside their namespace.
- **A project's export, signed, and its published schema** — the first lot of report plugins
  ([decision 0035](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0035-report-plugins.md),
  accepted on 2026-10-03). `GET /api/v1/projects/{id}/export` returns a zip of `export.json` — the
  project's targets, newest scans, gate verdicts, unresolved issues with their triage, counts, components,
  compliance state and checklist statements, as `vectispire-project-export` 1.0 — and `export.json.sig`,
  verifiable with `cosign verify-blob --key` against the instance's public key. For write accounts and
  auditors who see the whole project, images included, and integration keys with the `export` scope; no
  source, secret value, credential or e-mail address. Over 100,000 issues or components or 64 MiB, it is
  refused (409 `project-export-too-large`), never cut short. The schema is served at
  `GET /api/v1/schemas/project-export/1`. Audited `PROJECT_EXPORTED`, sent to the SIEM as the new
  `VECTI-SEC-032`; `VECTI-SEC-033` is reserved for the plugins themselves
  ([how](../guide/exports.md#project-export)).
- **The report plugins' registry** — the second lot of decision 0035. The platform governor registers a
  report plugin from its manifest — an image pinned by digest, the export major it reads, the one file it
  writes and its media type from a closed list (Office Open XML, OpenDocument, PDF, CSV, plain text; no
  HTML, no macro-enabled package), its output ceiling and timeout, and a signer, **required with no
  waiver** — at `POST /api/v1/report-plugins`. **With four-eyes on, each manifest digest waits for a second
  person**: an administrator, a CISO or another governor approves it
  (`POST /api/v1/report-plugins/{id}/manifests/{digest}/approval`), never the account that registered it
  (409 `report-plugin-four-eyes`) — even once four-eyes is switched off, since it was registered under it —
  while the previously approved manifest keeps serving. Setting a plugin back to a digest approved earlier
  waits for a second person too. A security lead
  switches an approved plugin on for a project they see whole
  (`PUT /api/v1/projects/{id}/report-plugins/{pluginId}`); the governor withdraws a digest with a
  justification, and it never runs nor registers again. No delete. Every gesture is audited
  (`REPORT_PLUGIN_*`) and sent to the SIEM as the new `VECTI-SEC-031`. A private plugin image is pulled
  and verified with the control plane's Docker configuration: the manifest holds no credential, and Vectispire stores none
  ([how](../administration/report-plugins.md)).
- **Report runs** — the third lot of decision 0035. A write account or an auditor who sees a whole project
  asks a report of a plugin switched on for it (`POST /api/v1/projects/{id}/reports`, 202): the run is
  queued in the database and claimed by the **control plane's** executor — the Docker endpoint the built-in
  worker uses, never an agent — two at a time by default (`VECTISPIRE_REPORT_CONCURRENCY`). At the claim it
  runs the manifest approved at that moment, builds the project's export for the requester as they see it
  then, verifies the image's signer with cosign **before the pull** (no waiver, the control plane's Docker
  configuration for a private registry), and runs the image **without any network**, the export alone and
  read-only, one output directory bounded by the manifest's `max_output_bytes` and 16 files, the manifest's
  timeout, exit 0 or failed. A run is `pending`, `running`, `produced`, `failed` or `refused`, with its
  reason (`GET /api/v1/projects/{id}/reports`); one of a plugin per project at a time (409
  `report-run-in-progress`); its executor renews its lease while it runs, and a run whose executor died is
  failed `executor_lost` once the lease lapses — seventeen minutes without a renewal. A
  produced run keeps the export it was given, purged by the evidence window; nothing else is kept of a run
  that did not produce. **On MySQL that export is bounded by `max_allowed_packet`**: about 32 MiB at the
  server's default 64 MiB packet, refused `export_too_large` before the plugin runs; start MySQL with
  `--max-allowed-packet=160M` for the whole 64 MiB, as the shipped composition now does. **An installation whose built-in worker is switched off cannot run report plugins**
  in this version: 409 `report-executor-unavailable`; a run queued before the worker was switched off is
  failed `executor_unavailable` once nothing has claimed it for seventeen minutes while no executor worked,
  rather than left pending for ever. Audited `REPORT_REQUESTED`, `PROJECT_EXPORTED`
  (`VECTI-SEC-032`, the export reaching a plugin), `REPORT_PRODUCED`, `REPORT_FAILED`, `REPORT_REFUSED` —
  the last sent to the SIEM as the new `VECTI-SEC-033` ([how](../administration/report-plugins.md#requesting-a-report)).
- **Report documents, checked, signed and downloadable** — the fourth lot of decision 0035. At the end of a
  run the file the plugin wrote is **checked on its bytes** against its manifest's media type: an Office
  Open XML package through the checklist import's zip guards, its main part of the declared type, and no
  VBA project, macro sheet, macro-enabled part, ActiveX control or external relationship but a hyperlink;
  an OpenDocument package with its `mimetype` first and stored and no `Basic/` or `Scripts/`; a PDF from
  `%PDF-` to `%%EOF`; a CSV or a text in valid UTF-8, with no NUL and nothing a browser would read as HTML.
  A file that is not what it declared is **refused**, the new reason `output_refused`, discarded unsigned —
  its SHA-256 kept on the run — and sent to the SIEM as `VECTI-SEC-033`. A file that passes is stored as a
  **package** with `provenance.json`, an in-toto statement in a DSSE envelope signed by the platform's key —
  the file itself is never signed raw — naming the run, the project, the requester, the plugin, its manifest, image and verified signer, the
  export's schema and SHA-256, the file's media type and SHA-256, the product version and the signing key.
  `GET /api/v1/projects/{id}/reports/{runId}/document` downloads it — always an attachment, `nosniff`, under
  `Content-Security-Policy: sandbox` — to anybody who sees the whole project, audited `REPORT_DOWNLOADED`;
  `cosign verify-blob-attestation` verifies it against the instance's public key.
  **The signature means provenance, not truth**: it says what the installation gave which image and what
  came back, not that the document renders the export faithfully — the kept export is how that is checked.
  Documents are purged with the exports by the evidence window, and with their project. On MySQL at its
  default `max_allowed_packet` a run's file is lowered to about 31 MiB, which `--max-allowed-packet=160M`
  restores to the manifest's ceiling. The runs gain
  `outputMediaType`, `signingKeyId` and `packageSha256`
  ([how](../administration/report-plugins.md#the-document-and-how-to-verify-it)).
- **The demonstration report plugin** — the fifth lot of decision 0035. `vectispire-report-demo` renders a
  project's export into `summary.xlsx` — a `Summary` sheet (the project, who asked, the version, the export's
  instant, the gate per target, the counts), one row per issue on `Issues`, one per checklist line on
  `Checklists` — and the same export into the same bytes: no clock, fixed zip dates and order. Another schema
  or major exits 2, an export missing a part exits 1, each with its reason. **A third image is released**,
  `ghcr.io/asmolabs/vectispire-report-demo`, distroless, signed by digest with the same identity as the two
  others, its SBOM and provenance attested; its manifest is a release asset,
  `vectispire-report-demo.manifest.json`, filled with that digest and the tag's identity and signed with its
  Sigstore bundle — verify it, then register it like any report plugin. It is the contract's test as much as a
  sample: every build renders the exports the suite generates and checks the workbook
  ([how](../administration/report-plugins.md#the-demonstration-plugin)).
- **Report plugins on screen** — the sixth lot of decision 0035. **Administration → Report plugins**, for
  the roles that read governance, lists every report plugin with its approved and pending digests and the
  history of its manifests — who registered, approved and withdrew each, and whether four-eyes applied. The
  platform governor registers a plugin or gives it a new manifest by pasting the JSON, which the page checks
  field by field and words before sending; enables and disables it; and withdraws a digest with a
  justification of 20 to 500 characters. A security lead approves a waiting digest; under four-eyes the
  account that registered it sees the button disabled and why. A project's page gains a **Reports** section,
  for a reader who sees the whole project: the plugins switched on for it (security leads switch them on and
  off), **Request a report** for write accounts and auditors, the runs with their state and reason in words —
  a refusal shown apart from a failure —, followed while one is waiting or running, the download of a
  produced run's signed package, what it holds and the link to the commands that verify it, and **Download
  the export**. Every refusal the server names (a disabled plugin, no approved manifest, no executor, a run
  already under way, four-eyes) is said in the reader's language. Marking a withdrawn manifest's documents
  comes with the next lot ([how](../guide/exports.md#reports)).
- **Withdrawn report documents, and asking whether a document still stands** — the seventh lot of decision
  0035. Withdrawing a manifest digest now withdraws **every document it produced**, which stay stored and
  downloadable: their runs carry `withdrawnAt`, `withdrawnBy` and `withdrawalJustification`, the download
  answers `Vectispire-Document-Status: withdrawn` (`upheld` for every other document), and a run in hand when
  the digest is withdrawn signs nothing (failed `plugin_unavailable`). `GET /api/v1/report-documents/{sha256}`,
  for any signed-in account, takes the SHA-256 of a package or of the file inside it and answers its
  `standing` — `upheld`, `withdrawn` or `unknown` — with the runs that produced it, their plugin, manifest and
  image digests, signing key and withdrawal. A document of a project the caller does not see whole answers
  `unknown`, exactly as one never produced. On a project's **Reports** section a withdrawn document's run is
  marked **Withdrawn** with the date, who withdrew it and why, and its download is followed by what it is
  worth. `REPORT_PLUGIN_WITHDRAWN` counts the documents withdrawn; V79 adds three indexes to the runs
  ([how](../administration/report-plugins.md#does-the-installation-still-stand-by-a-document)).
- **Forge connections: a read-only token to a GitHub or a GitLab, probed before it is kept**
  ([Forge connections](../administration/forge-connections.md), decision 0037, lot D1 — the discovery
  and the import of repositories come next). `/api/v1/forge-connections`, administrators only, on
  screen with lot D7 (above). The token is presented to the forge once through the outbound guard and refused when it is
  rejected, broader than read-only (GitLab: `read_api`; GitHub: a fine-grained token, or a classic one on
  Enterprise Server, flagged `canWrite`), or the server is older than GitLab 16 or GHES 3.12. A
  self-managed server on the internal network is reached when the administrator says so, behind its own
  CA when it is pinned for that connection — there is no switch that skips verification. The token is
  encrypted with its row as context, replaced in place, re-sealed when the connection is saved during an
  `ENCRYPTION_KEY` rotation, and never returned. Audited `FORGE_CONNECTION_CHANGED` and
  `FORGE_CONNECTION_REFUSED`; signalled `VECTI-SEC-034`, and `VECTI-SEC-036` for a blocked address or a
  refused scope.
- **Forge discoveries: a GitLab's repositories listed in the background, kept as a snapshot and compared
  run to run** ([Discovering repositories](../administration/forge-connections.md#discovering-repositories),
  decision 0037, lots D2 and D3 — choosing and importing repositories come next, and GitHub's listing with
  lot D4). `POST /api/v1/forge-connections/{id}/discoveries` answers 202 with a `pending` run that a
  control-plane instance takes under a lease — a restart resumes it — and `GET …/discoveries/{discoveryId}`
  reports its progress; one per connection at a time (409 `forge-discovery-in-progress`). The groups and
  projects the token is a member of are listed (`membership=true`, `min_access_level=10`) with their
  default branch, archived, fork, visibility, last activity, language and size — **a value GitLab did not
  give is kept `null`, unknown, never zero** — and a project in a user's own namespace is flagged
  `personal`. `…/repositories?change=new|changed|gone` reads the comparison; **only a completed run marks a
  repository gone**, and nothing is deleted. Bounds: thirty minutes and 20,000 repositories per run, a
  rate-limit wait of up to a minute spent inside it — past any of them the run ends `partial`. Every
  request goes through the outbound guard and the connection's pinned CA; a next page on another origin is
  never followed — the run fails, recorded `FORGE_CONNECTION_REFUSED` and signalled `VECTI-SEC-036`.
  Each discovery queued is audited `FORGE_DISCOVERY_REQUESTED` (a request answered 409 records nothing),
  not signalled. Administrators only; on screen with lot D7 (below).
- **Forge discoveries: a GitHub's repositories too** — github.com, Enterprise Cloud with data residency
  (`<subdomain>.ghe.com`) and Enterprise Server 3.12 or later at `/api/v3`
  ([what is listed](../administration/forge-connections.md#discovering-repositories), decision 0037, lot D4).
  A GitHub discovery no longer answers 409 `forge-discovery-unsupported`. A fine-grained token lists the
  connection's owner; a classic token (Enterprise Server) every organisation its user belongs to and the
  user's own repositories, flagged `personal` and offered unticked. The listing carries the default branch,
  archived, fork, visibility (`internal` included), `pushed_at`, language and size, pages by `Link` on the
  connection's own origin, and waits out GitHub's primary and secondary rate limits. **An organisation the
  token cannot read — single sign-on not authorised, an IP allow list — no longer stops anything**: the run
  goes on, ends `completed`, and names it in a new member of the discovery, `unreadableNamespaces` (`path`,
  `reason`), and in `detail`; **none of its repositories is marked gone by that run**. Imported as GitLab's
  are, the organisation a solution and each repository its own project. Migration V80
  (`t_forge_discovery.unreadable_namespaces`).
- **Forge imports: a discovery's repositories selected, previewed and imported as ordinary targets**
  ([Selecting and importing](../administration/forge-connections.md#selecting-and-importing), decision 0037,
  lots D5 and D6 — the screen is lot D7). `GET …/discoveries/{discoveryId}/selection` is the table, filtered
  and paged on the server — archived and forks hidden by default, inactivity, language, visibility,
  namespace, a path pattern, personal and present — with each repository's **presence by identity** (the
  repository form's duplicate rule: its HTTPS or SSH clone URL against every target's, whatever the branch
  and sub-path) and the solution and project GitLab's layout proposes (top-level group → solution, parent
  subgroup → project); `POST` on it applies proposed / all / none / invert / add / remove. `POST
  …/imports/preview` says what would be created, reused, skipped or refused, the clone credential per host,
  the first scans and **who will see the new targets**; `POST …/imports` creates up to 1,000 targets **in one
  transaction**, through the forms' own gestures and audit entries, planned again inside it so that **a
  replay creates nothing**. The forge's default branch; no schedule of its own — the default applies, at
  each target's own slot rather than all at the next tick; first scans only when asked, one every 60 seconds
  by default (10 s to 10 min); no grant. One `FORGE_IMPORT_APPLIED` entry per import, signalled
  **`VECTI-SEC-035`** once when it created something. Administrators only. The connection's own token never
  clones. Deleting an imported target drops its provenance; deleting the connection keeps the targets.
  Migration V78 (`t_forge_import_link`).
- **Forge connections, discovery and import on screen** ([On screen](../administration/forge-connections.md#on-screen),
  decision 0037, lot D7). **Administration → Forge connections**, administrators only: each connection with
  its token's kind and scopes, whether it can write (*Not reported* for a GitHub fine-grained token —
  unknown, not read-only), its expiry announced fourteen days ahead, the network statement, the pinned CA,
  the last discovery and the targets imported; adding one with a CA pasted in PEM and read for its shape in
  words before it is sent, the probe's refusal shown as the server words it; replacing the token in place;
  renaming or changing the network statement or the CA; deleting, the targets kept. Each connection's page
  takes three steps: **discover** (the run followed with a back-off until it ends, its counters, a partial
  or failed run's reason in words, the comparison's figures each opening its list), **choose** (the
  server's filtered table, what each filter could not judge counted, proposed / all / none / invert / by id,
  personal namespaces unticked at first, an id the server drops named), and **place and import** (the
  filing per namespace or repository, the clone credential per host, first scans off by default and spaced
  10 s to 10 min, a preview saying who will see each target, an import that sends exactly what was
  previewed — at most a thousand at a time — and a result linking each target). No route changes.
- **A checklist line can measure change reviews — *every merge request is approved by a peer before
  merge*** ([the rule](../administration/checklist-templates.md#change-review-how-changes-reach-a-branch),
  [what the forge is asked](../administration/forge-connections.md#change-reviews-what-the-checklists-ask-the-forge),
  decision 0037, lot G3). A `change_review` rule states the approvals by people other than the author
  (`minimumApprovals`), the window (`windowDays`), the share of merged changes that must have them
  (`minimumRatio`) and, optionally, the branch. An hourly maintenance turn reads each repository's forge
  through the connection that imported it — or one whose discovery listed its URL —, never on a request:
  the **settings** where the forge has them (GitLab Premium and Ultimate approval rules, *Prevent approval
  by author* and the protected branch; GitHub rulesets and branch protection), which pass the line alone
  when they require the approvals, refuse the author's own and refuse a direct push; and the **history** on
  every edition — the **GitLab Community Edition** included, which has no approval rule and answers 404 for
  the settings: the merge requests or pull requests merged in the window and who approved each, **an
  approval by the author counted nowhere**. The line shows *47 of 47 merged merge requests approved by a
  peer in 30 days*, or the settings in a sentence, and the signed document prints it. No data, never a pass,
  for a repository no connection knows, a token refused (on GitHub a fine-grained token also needs **Pull
  requests: read**; GitLab's `read_api` already covers it), more than 500 changes in the window, or nothing
  merged in it. The template editor offers the kind, proposing one peer, every change and thirty days.
  Migration V81 (`t_forge_review_reading`).
- **A checklist line answers "library X is used" and "the versions of family Y in use", and a range of
  versions** ([Components](../administration/checklist-templates.md#components-presence-versions-and-ranges)).
  A `component_present` rule passes when a package matching its prefix is in the newest analysed SBOM,
  **whatever its version — one a Maven BOM manages, which Syft writes `UNKNOWN`, included**: a line that had
  no automatic answer on a compliant project using a BOM now has one. It fails when the package is absent,
  and has no data without a fresh analysis, or where the newest analysis no longer holds its SBOM and its
  inventory lists nothing. A namespace prefix (`pkg:maven/org.example.platform`) lists, per repository,
  each of its packages with its versions, twenty at most and the rest counted — on `component_versions`
  too. A `component_versions` line now takes **Maven version ranges** beside exact versions on a
  `pkg:maven/` package — `[1.17,2.0)`, `[1.17.7]`, `(,2.0)`, unions — in Maven's own order: `1.17-SNAPSHOT`
  and `1.17-RC1` before `1.17`, `5.3.0.RELEASE` equal to `5.3.0`; a range that does not read is refused in
  words when bound. Where a version stays unstated, the evidence says it is managed outside the SBOM and
  that an SBOM produced by the build resolves it. The template's rule editor offers both, in French and
  English.
- **A coverage line may measure a scope of packages**
  ([how to write one](../administration/checklist-templates.md#coverage-over-a-scope-of-packages)). A
  `coverage_threshold` rule takes an optional `scope` — `include` and `exclude` patterns over package
  paths, `**/service/**`, `org/example/**`, `**` for whole segments and `*` within one — decided in the
  template rather than in each build's coverage filter, where a reviewer never saw it. The figure is
  covered over total across the matching packages; the evidence names how many matched, and the
  measurement's summary — the signed document's `Evidence` sheet — states the scope beside the figure. To
  measure it, a coverage import now keeps its counts per package beside its totals (a JaCoCo or Cobertura
  `<package>`, an lcov file's directory), up to 10,000 packages and only when they add up to the totals.
  A scope matching nothing, an import from before this version (upload the report again) or one whose
  packages were not kept is no data in those words — never 0 %, 100 % or the report's totals. Patterns
  that would not read as written — `org.example.service`, `**/serv**`, `?` — are refused when the rule is
  bound. Until a line is rebound with a scope, nothing changes.
- **A build's SBOM completes the scanner's inventory** ([Importing a build's SBOM](../administration/plugins.md#importing-a-builds-sbom),
  [decision 0039](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0039-a-build-sbom-completes-the-scanners-inventory.md),
  lot G10). The scanner reads a Maven tree's poms: a version a parent's BOM manages came out as
  `UNKNOWN`, and a library pulled in transitively was not listed at all, so a checklist line asking
  whether it is used answered a false "no". A declared source may now deliver `sbom`: `POST
  /api/v1/repositories/{id}/build-sbom-imports` takes the CycloneDX JSON the build wrote
  (`cyclonedx-maven-plugin`'s `makeAggregateBom`, the Gradle CycloneDX plugin), spec 1.4 to 1.6, up to
  32 MB (`VECTISPIRE_MAX_BODY_SBOM_IMPORT`) and 50,000 components, fetching nothing it refers to; the
  CLI's `build-sbom` sends it. **Each scan's inventory is the scanner's, completed by the newest build
  SBOM of its branch**: the union of both, matched by purl, the build's stated version winning, the
  scanner's kept beside it. The newest completed scan is completed as the import is answered, and every
  later scan as its inventory is written; older scans keep what they were given. The component search,
  the consolidated inventory, its CycloneDX export, the project export, the licence inventory and its
  tallies, and the `component_versions` and `component_present` checklist lines all read the completed rows, each saying who
  listed it. Vulnerability matching is unchanged, and an SBOM opens no issue. Audited
  `BUILD_SBOM_IMPORTED`; a refusal `REPORT_IMPORT_REFUSED`, `VECTI-SEC-027`. The SBOMs leave with the
  evidence window and with their repository. Migration V82 (`t_build_sbom`, `t_build_sbom_component`,
  five columns of `t_component`), nothing to do.
- **A weekly record of the OWASP Top 10 coverage starts now.** Every six hours at most, the maintenance
  turn records, for every repository and image — scanned or not — and for each of the ten categories,
  the state the OWASP grid shows (findings, not measured, not covered, nothing found), the open findings
  it counts, and apart from them the open findings whose triage is settled, so that accepted risks can be
  shown as such — for a target never scanned, its findings as the grid counts them once a target beside it
  is scanned, so that a project's or an estate's week reads what the live grid reads. The current week
  (Monday 00:00 UTC) is rewritten until it closes; a closed week keeps its
  last capture. **Weeks before the upgrade have no recorded state** — whether a category was covered or
  measured then depended on settings and rules that have moved since, and the weekly view below says
  "not recorded" for them rather than guess.
  A deleted target's rows go with it (migration V67), and the record is purged by the evidence
  window, *Evidence kept for (days)* (`evidence_retention_days`, 400 days by default, zero keeps it for
  ever), as the gate's verdicts and the compliance captures are: a week is kept while any of it is
  inside the window, and a purged week reads as reconstructed in the weekly view below.
- **The OWASP Top 10, week by week: `GET /api/v1/owasp/coverage/weekly`.** Up to 52 ISO weeks (the
  last 12 by default), over the caller's estate or one project or solution, for the targets they may see
  (a scope they see nothing of answers 404, as an absent one does). Each week gives, per category, the
  state, the open and the settled findings as the weekly record captured them, and the issues opened and
  resolved in the week. **A week before the record is reconstructed from the issues' dates** and says
  so: its state and settled figure are `null` rather than guessed, and its open figure counts every issue
  open at the week's end, whatever its triage — the triage of a past date is not known. An earlier
  resolution of a reopened issue counts — not open from that resolution to the reopening, and a
  resolution of its week — from the reopening entries of the triage history; a reopening before this
  release left none, and such an issue still counts as open between that earlier resolution and its
  reopening. Each week and category also gives **`reopened`**, the issues a recorded reopening brought
  back in the week — what makes open rise with no opened figure to match. **It is `null`, not zero, on a
  week that began before reopenings were recorded** (dated by V68's application, a day's margin aside);
  `reopenedRecordedFrom` names the first week that has it.
- **The live OWASP grid takes a project or a solution too: `GET /api/v1/owasp/coverage?project_id=…` or
  `?solution_id=…`**, with the weekly view's rules — both at once answer 400, a scope that does not exist
  and one the caller sees nothing of answer 404 in the same words, and one seen in part is computed over
  the targets they see. Every figure is narrowed to the scope, whether anything was scanned included: a
  project nothing has scanned reads *not measured*, however covered the rest of the estate is. The
  response gains `scope` (`kind`, `id`, `name`, `partial`, `targetCount`, `null` without one); the
  category declarations are the category's, whatever the scope. Without a parameter the grid is
  unchanged. On screen, the OWASP page's current grid has the weekly view's scope picker, the scope kept in the
  address, and each open count opens the backlog of its category in the same scope.
- **New backlog filters for that view's figures**: `owasp_category` (`A01`…`A10`, placed as the grid
  places issues — a vulnerability is `A06`), `open_at` (open at the end of that day, UTC) and
  `first_seen_from` / `first_seen_to` / `resolved_from` / `resolved_to` — `open_at` and the resolved range
  read a reopened issue's earlier resolutions the same way — and `reopened_from` / `reopened_to` (a
  reopening the triage history recorded in that range). **`owasp_category=any`** lists the issues placed
  in any of the ten categories — a week's totals — and never a licence, quality, plugin or import
  finding, which no category holds. **With a date and no `state`,
  `GET /api/v1/issues` lists every state**, since the issues open on a past day are mostly resolved
  since; the default stays `open` otherwise.
- **The OWASP report screen gains a "By week" view** (*OWASP report* → *By week*, or
  `/owasp?view=weekly`): a heatmap of the ten categories over 12, 26 or 52 weeks or a chosen range, for
  the whole estate or one project or solution; the curves of what is open per category; the issues
  opened, reopened (stacked on the opened, in purple) and resolved each week; the selected week's figures and their change since the week before;
  and that week's grid. **Reconstructed weeks are hatched** and their curves dashed — their open count
  includes accepted risks, so no change is shown across the week the record started. **Accepted
  risks are shown apart**, in grey, never added into the open count. Every count opens the backlog it
  counts — open at the week's Sunday (not settled, on a recorded week), or first seen / resolved /
  reopened from its Monday to its Sunday, in the same scope — **the totals included**, which open the
  issues placed in any category (except a recorded week's total open count where a category was not
  measured: the grid counted nothing there, and the list would). A week before reopenings were recorded
  shows a dash for them, not a zero. The backlog says what it was asked in a banner, with the way back
  and a way to clear it. The figures export as CSV, one row per week and category with the
  reconstructed flag; *Print / PDF* prints the view without the application's menus (the browser's
  own "save as PDF" — no PDF is generated on the server). Window, scope and selected week are in the
  address, so a link reproduces the view.
- **The OWASP report links to the findings it describes.** Under each category heading, *View the N
  findings* opens the repository's open, unsettled findings in that category — the same list the grid's
  count opens — or says there are none. The identifiers the model was shown (CVEs, rule ids, packages)
  link to their issue, or to a search when several issues carry one; an identifier the prose cites
  without the model having been shown it stays text.
- **The OWASP report can be written after each repository scan**
  ([OWASP report](../guide/risk-analysis.md#the-owasp-report-written-by-a-model)). With **Write the OWASP
  report after each repository scan** (`ai_review_owasp_after_scan`, off by default) and model review on,
  a repository scan that completes asks the model for that repository's report, built from that scan —
  never a failed scan, never a container image. The request is queued with the scan's results and
  written beside the scans, never holding one up: one report at a time per instance, and none started
  while any report is being written, by another instance or from the button, since a local model answers
  one request at a time. A repository whose report is being written is not asked again, and scans of one
  repository arriving while its report waits are folded into one, from the newest. A failure is recorded
  on the report as for a report asked by hand, and the scan stays completed. The audit log records each
  one as `AI_REVIEW_REQUESTED` with no user. Off, nothing changes. A request held by an instance that
  stops before starting it is lost; the next scan asks again.
- **Experimental: other scorecard weights, side by side with the production ones.**
  `GET /api/v1/scorecards/simulation`, administrators only, scores every visible target, project and
  solution under the card's formula and under the weights asked for, with each row's risk points; with
  no parameter the two agree. It served to decide the formula above, sets both ways of grading a scope
  — the weakest link the card uses and the rejected sum — beside each other, and is retired in the
  release after this one ([how](../guide/repositories.md#score-simulation)).

### Security

- **Kubernetes: in a pod, a destination an administrator sets is also refused ports 6443 and 10250 on every
  address** — the API server's and the kubelets' — beside the cluster's API service: kube-proxy forwards the
  service to addresses no setting names. Forge connections, webhooks, the AI server and the SIEM collector are
  concerned. An API server a managed cluster publishes on 443 is the NetworkPolicy's to keep out, as the
  installation guide and the chart's README now say.
- **A forge import clones only from its connection's host.** A repository whose clone URL — the HTTPS one, or
  the SSH one when a key is chosen — is not on the connection's host is refused by the preview and the import,
  and no credential of that host is proposed for it: the forge's listing no longer decides where a target is
  cloned from. A GitLab whose SSH clones go through a separate host imports over HTTPS.
- **The composition's database health check no longer puts the MySQL root password on a command line.**
  `mysqladmin ping -p"…"` ran every ten seconds with the password among its arguments, which `ps` shows to
  every user of the container and of the host. It now reads the password from an option file only its owner
  can read, written by a shell builtin and removed after each ping. Applies to `docker-compose.yml`; the Helm
  chart runs no database.
- **The composition names its MySQL and Keycloak by digest.** `mysql:8` and `quay.io/keycloak/keycloak:26.0`
  were tags a registry can republish, and the database's data is in the first image's hands; they are now
  `mysql:8.4.11@sha256:…` and `keycloak:26.0.8@sha256:…`, what both tags resolved to on 2026-10-15, and
  `docker compose up` pulls them once. A volume an 8.4 server created — what `mysql:8` has named since 2024 —
  moves to 8.4.11 with nothing to do. One created by an older `mysql:8` the host had kept from elsewhere, 8.0
  to 8.3, is upgraded in place at the first start and no longer opens with that server: back it up first.
  The evaluation Keycloak keeps nothing between restarts.
- **Agent credentials and the evaluation Keycloak no longer sit in reach of `docker inspect` or a published
  default.** The composition's `with-agent` profile passed `VECTISPIRE_AGENT_TOKEN` and
  `VECTISPIRE_AGENT_SIGNING_KEY` as environment, which every client of the daemon — both socket proxies
  included — reads back; they are now files under `/run/secrets/`, read through the configuration tree as the
  Helm chart's agents read them. **Keep both lines in `.env`**, empty if unused: the agent does not start while
  either is undeclared. The `sso` profile's Keycloak administrator defaulted to `admin`/`admin`; it now refuses
  to start without `KEYCLOAK_ADMIN_PASSWORD` in `.env`, and the evaluation realm's published password is
  temporary, changed at the first sign-in ([single sign-on](../administration/sso.md)).
- **An HTTPS token sealed for an agent is bound to its host and user name, and a deployment key to
  being one.** The token was sealed alone while its host travelled beside it, so the envelope stayed
  valid whatever host it was paired with; the agent now opens it only under the host and user name it
  was sealed for, and refuses the scan otherwise. The envelope format is `sealed:v2:` and an agent
  vouches for it in its signed sealing-key announcement; migration V86 forgets the sealing keys
  accepted before, which every current agent announces again at its next start.
- **Three settings a CISO could change are no longer theirs.** *Allow a private webhook URL* is an
  administrator's, like the SIEM's private switch: with the channels' test button quoting the sender's
  error — a refused connection, a timeout, an HTTP status, and with the switch off the address a host name
  resolved to — a CISO could map the internal network from it. The button now answers delivered or not
  delivered, the cause in the server log. The tracker's project and Jira account are an administrator's,
  like its URL and token: the token acts on any project of its host, so choosing the project chose where it
  wrote; a GitHub project must be `owner/repository`, refused otherwise when saved and at the send, where a
  path after it had steered the token's request to another resource. And *Evidence kept for (days)* is a
  platform governor's: a CISO or an administrator could set it to one day and purge, at the next turn, the
  gate verdicts, compliance captures and OWASP weeks that record their own controls ran
  ([settings](../administration/settings.md#who-may-change-what)). Stored values are kept; an
  integration writing these through `PUT /api/v1/settings` with another role now receives 403.
- **Four authorization gaps closed.** A key restricted to a repository could export the project whose
  only repository it was, though such a key never sees a project whole; it is now answered as absent there,
  as on its checklists. An administrator could revoke a platform governor's API key, which only a governor
  may administer; it is refused. The exceptions register read every exception and filtered afterwards, and
  its cursor, like the gate verdict register's, named the last row read, visible or not: a reader
  restricted to one repository, paging one row at a time, read the timing of every verdict and the instant
  and issue id of every risk acceptance in the estate. A restricted reader's pages are now read within its
  targets. And the statement of applicability (`GET /api/v1/compliance/soa`, `…/soa/{framework}`) was
  readable by every signed-in account, while its overdue reviews already required governance read; both
  now require it, as the reference said.
- **A report document, and a checklist revision, are read by who sees what they carried.** A document
  was served to whoever saw the project whole at the download, so a repository taken out of the project
  after the run left its findings readable by somebody it was never shown to. A run now records the
  targets its export carried, and the download and the document status route also require the caller to
  see each of them; documents produced before this release recorded none and are read only by somebody who
  sees everything
  ([decision 0042](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0042-a-report-document-is-read-by-who-sees-what-it-carried.md)).
  A submission's and a sign-off's stored measurements, the signed package and the statement a project
  export embeds carry the evidence of every repository the project held then, and were served to whoever
  saw the project whole now. They now also require the caller to see each of those repositories — named by
  the stored evidence itself, so revisions submitted before this release are covered without a migration;
  anybody else is told the revision does not exist, and a project export carrying such a statement is
  refused rather than cut. A report run records those repositories among its export's targets
  ([decision 0042 §5](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0042-a-report-document-is-read-by-who-sees-what-it-carried.md)).
- **The SCIM directory no longer binds an existing privileged account, or one with a local second
  factor, to an identity-provider subject.** It could not grant those roles, but it could bind an
  account that already held one, and the next sign-on skipped that account's password and second
  factor. A first binding of a privileged account is now refused unless
  `VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS=true` allows it — the rule a sign-in claim already follows —
  and of an account with a local second factor always ([single sign-on](../administration/sso.md)).
- **Changing your own password revokes the API keys you issued**, as an administrator's reset already
  did: the other sessions closed, but a key minted by whoever knew the old password kept acting for the
  account. The answer carries `revokedApiKeys`, and each key revoked is its own audit entry. A pipeline
  key owned by an administrator who changes their password stops working: issue a new one.
- **The single sign-on hand-off is no longer a session.** The cookie lived sixty seconds, the row
  behind it a session's hour, and its value worked as a bearer token until it was exchanged. It is now
  stored apart, exchanged only, and expires with the cookie.
- **The sign-in counters can no longer be walked around.** A name the database's collation equates with
  an account's — `jeßica` for `jessica`, `æ` for `ae` — counted against a counter of its own, so the lockout
  told an existing account from an absent one; the name is now folded as MySQL compares it, checked against
  the server's own collation. The collation also reads past characters an account name never contains — the
  soft hyphen, the zero-width spaces and joiners, the word joiner, the byte-order mark, most control
  characters — so `alice` typed with a soft hyphen inside (U+00AD) opened `alice` and met its lockout while
  counting under a name of its own; a typed name outside the account names' grammar (letters, digits, `.`,
  `_`, `-`) is now answered as an unknown one, the right password included, and an accented spelling such
  as `Àlice` no longer signs in to `alice` either. An IPv6 caller had a fresh bucket for every address of
  its /64, which its host picks at will; the sign-in, bearer-token and webhook ceilings now count it by its
  /64, while the audit log keeps the full address. And a successful sign-in erased its address's failures:
  signing in to one's own account between attempts reset the per-address ceiling. Only the account's and
  the name's counters start again now.
- **The outbound guard refuses more of what no setting should reach.** The cloud metadata addresses that
  are not link-local — Alibaba's `100.100.100.200`, AWS's IPv6 `fd00:ec2::254`, Oracle's legacy
  `192.0.0.192`, Azure's WireServer `168.63.129.16` — and the unspecified address (`0.0.0.0`, `::`), which
  reaches the local machine, are refused under every policy, for a clone as for a request. A database or
  Docker daemon reserved as `localhost` is reserved on every loopback address. A forge listing's next page
  must stay under the connection's API path, not merely on its host
  ([forge connections](../administration/forge-connections.md)).
- **An in-cluster agent's way back to the Ingress opens the port it names, not every port.** The Helm chart's
  `agents.networkPolicy.allowTo` became an egress rule without `ports`, so the entry an agent needs to reach
  the ingress controller — whose pods lie in the excluded pod range once kube-proxy has translated the
  LoadBalancer address — opened every port of those pods to anything escaping a scanner, and an entry for
  an internal Git host every port of that host. Each entry now carries its own `ports` (`protocol`
  defaults to TCP) and is a rule of its own; **an entry without them is refused at render**, the message
  naming the fix, since the chart cannot tell all ports meant from ports forgotten. `agents.networkPolicy.dnsTo`,
  empty by default, narrows DNS from port 53 anywhere to your resolvers
  ([installation](../getting-started/installation.md#kubernetes)).
- **A report plugin's file is no longer signed raw by the platform's key.** `v0.11.0-rc.1` put a detached
  `<output>.sig` in the package, made with the key that signs VEX, CSAF and the project export, so a plugin
  image could obtain the platform's signature on any bytes it wrote. The package now holds the file and
  `provenance.json` only, and the file is bound by the provenance's subject
  ([how to verify](../administration/report-plugins.md#the-document-and-how-to-verify-it)). Packages a
  release candidate produced keep their `.sig`: do not rely on it.
- **The upstream rule catalogue is read without following a link.** A symbolic link committed upstream — a
  `LICENSE` pointing at a file of this host, a secret mounted under `/run/secrets` say — was followed by the
  fetch: shown on the licence preview, or stored as a rule. A linked file is now left out, a linked licence
  leaves the catalogue without one and the fetch is refused, and no file is opened through a link
  ([rule sets](../administration/rule-sets.md)).

### Fixed

- **A stored tracker token, webhook secret or AI API key whose state could not be read says so**, with the
  server's reason, instead of "none stored".
- **The OWASP page's model-written report refreshes on its own** every five seconds while it is being
  written, and its repository picker offers only the repositories of the solution or project chosen above
  the grid — a chosen repository and its report are dropped when the scope no longer holds them.
- **The attack-surface repository picker is announced by its label**, not by its placeholder or the
  repository shown.
- **Screens no longer state what they did not read.** A failed read of the licence conflicts showed "No
  blocking conflict" over a list nobody had read; an unreadable threat-feed status showed "0 KEV CVEs" and
  "Never"; the remediation plan and the attack paths kept the previous scope's or repository's figures under
  the new selection. Each now says the read failed, with the server's reason — as do the other panels of the
  licences, remediation, security posture, quality, scan detail and attack-paths screens, which stayed empty.
- **Days shown inside a sentence read dd/MM/yyyy like every other date**: the dashboard's score-formula note
  and its chart axes, the weekly OWASP view (window, week, squares, figures table, reopenings note), the
  backlog's weekly drill-down banner, and a checklist proof's "performed on" and "valid until" dates. The
  interface's i18n check now refuses a date pattern not written day, month, year.
- **The verdict register and the security posture name the policy that decided in the reader's language** —
  "Built-in default", "Global policy", "Target policy" with its version — instead of the stored value
  (`BUILT_IN`, "global v2").
- **The tracker token's expiry and refusal dates, and the forge screens' dates, are written dd/MM/yyyy** like
  every other date, instead of year first (`2026-09-29`): the Settings screen's tracker card, and the forge
  connection, discovery, selection and import screens.
- **The gate's verdict register no longer fails on a verdict that names no target.** One such row — restored
  or written by hand, since the application never records one — made the whole register and section 09 of
  the evidence bundle answer 500; it is now listed with no target, to whole-estate readers only. The register
  also **names each target** (`target_name`) instead of showing "Repository 5", and only targets the reader
  may see.
- **The attestation is dated by the server's check of the audit chain** (`checkedAt` on
  `GET /api/v1/audit-log/verify`), no longer by the browser's clock.
- **The AI-written OWASP report's 300-finding sample keeps the riskiest findings** — KEV first, then by
  severity — instead of the first finding types in alphabetical order, which could leave every vulnerability
  out.
- **The documentation says which client address `trustedProxies` believes** behind a load balancer or a
  Kubernetes node that translates the source address, and how to restore it for each kind of load balancer;
  the SIEM guide's note on `src` behind a load balancer was out of date.
- **Without an identity provider, the compliance report counts local TOTP.** The audit-logging controls were
  capped at 65 with "no second factor" whenever no provider was configured, even with TOTP enrolled on every
  account. Once every active account holding a password has enrolled, the cap is 85 — the one already applied
  to a provider beside an open password, since TOTP is chosen per account; otherwise it stays at 65 and the
  report says how many of those accounts have no second factor.
- **The OWASP grid and the REST reference say how a category is really covered**: by the finding's type, or,
  for code analysis, by the category the rule declares — not by the type alone, and not "three categories out
  of ten". The reference now lists the OWASP report routes (`/repositories/{id}/owasp-review`, its PDF) and
  the category declaration (`PUT /owasp/coverage/{category}/declaration`).
- **A repository's Imports window says whether a coverage import kept its counts per package**, and why not
  (too many packages, a path refused, inconsistent figures, or imported before packages were kept). The
  gate-policy dialog's title follows a language switch, and the issue and attack-surface filters keep an
  accessible name once a value is chosen.
- **A screen no longer shows the answer to an earlier request.** Switching the dashboard's window, searching
  a second CVE on the EPSS page, opening another dossier in the history or picking another package in the
  blast radius could leave the slower, earlier answer on screen under the new label — one CVE's AI
  explanation under another's numbers. The last request asked is now the one shown. The attack-surface page
  waits for the scans it launched to finish rather than for the first endpoint, and the blast-radius and
  attack-surface pages say when a list failed to load instead of staying empty.
- **A severity has one colour on every screen**: critical red, high orange, medium blue, low grey. High was
  red on the issue list and the solutions, orange on the exceptions, the attack paths and the dashboard.
- **The ticket sweep no longer overwrites a reference a person attached while it opened a ticket.** The
  sweep reads its candidates, then calls the tracker; a reference attached in between was replaced by the
  one just opened, and the person's ticket lost its link. The issue now keeps the person's, and the
  ticket opened is named in the log and in its audit entry as not recorded on the issue. Marking a ticket
  closed likewise touches only an issue still carrying that reference.
- **The SBOM diff no longer invents licences.** A component that declared none was given one guessed
  from its name — `MIT` for anything containing "mit" (`commit-graph`, `summit-ui`), `Apache-2.0` for
  `spring-` and `commons-`, `GPL-3.0` for "gpl" — and the first declared licence only of the others, so
  `GET /api/v1/sbom/diff` and `…/diff/latest` reported licence changes nobody had declared. A licence is
  now the build SBOM's declaration, else every licence the scanner's SBOM declares (joined by `OR`), else
  `UNKNOWN` — the reading the licence inventory already used. **And an unreadable SBOM is no longer an
  empty one**: the diff swallowed the parse error and compared nothing, which read as every component
  removed or as no change; it now answers 409 with the type `urn:vectispire:problem:sbom-unreadable`, and
  the server logs which scan.
- **A triage made while a scan ran is no longer lost.** A scan read the target's issues when it began
  writing its results and saved them whole at the end; a decision committed in between — a triage, an
  approval, a review, a ticket attached — was put back to what the scan had read, with no error and no log
  line. Each issue now carries a revision (migration V89): a scan that finds an issue changed under it reads
  it again and folds once more, the decision kept, and so does a SARIF import; a decision whose issue a scan
  changed under it is refused with 409 `issue-changed-meanwhile` rather than writing the scan's changes away.
- **A tracker behind an internal CA is reached: its CA can be pinned, as a forge connection's is.** Every
  call to the tracker — opening a ticket on GitLab, GitHub, Jira or ServiceNow, closing it, Jira's
  transitions lookup, ServiceNow's incident lookup — was verified against the Java runtime's trust store
  alone, so a self-hosted tracker whose certificate came from the organisation's own CA failed the
  handshake on every call: no ticket was ever opened, and the hourly sweep retried with a line in the
  server log as the only trace. The administrator-only setting `ticket_ca_pem` takes that CA in PEM; it
  is checked when saved by the forge connections' rule (a CA, current, within 8 certificates and 16,384
  characters) and **replaces** the runtime's store for the tracker alone — the public CAs are then not
  trusted for it, and the tracker's name is still verified. The settings screen shows its subject and
  expiry, read from `GET /api/v1/settings/ticket-ca` ([a tracker behind an internal
  CA](../integrations/ticketing.md#internal-ca)).
- **A tracker token that expires is announced before it does, and one the tracker refuses is said to
  have stopped working.** A lapsed token — GitLab now forces an expiry, a year at most by default — made
  the hourly sweep fail on every call with a log line as the only trace, for ever. GitLab's and GitHub's
  reported expiry is read when the token is saved and daily after (through the pinned CA), a date can be
  declared for Jira and ServiceNow (`ticket_token_expires_on`, administrator-only), and the tracker card
  shows it fourteen days ahead as the forge connections' list does, *Expiry unknown* when nothing is
  known; a `401` or `403` met by the sweep (a `401` by the daily check) shows *Stopped working* — but
  not GitHub's rate limit, a `403` carrying `x-ratelimit-remaining: 0` or `retry-after` — until a
  call is accepted again or a new token is saved. Each change is logged once at `WARN`, not every hour.
  `GET` and `PUT /api/v1/settings/ticket-token` answer `expiresAt`, `expirySource`, `refusedStatus`,
  `refusedSince` and `checkedAt` beside `configured` ([when the token
  expires](../integrations/ticketing.md#token-expiry)).
- **The catalogue import leaves out the rules that duplicate gitleaks, which found every leaked key a
  second time.** Choosing `generic` imported `generic/secrets/gitleaks/`, 175 rules ported from the gitleaks
  rules the secrets step already runs, and 27 rules of `generic/secrets/security/` whose token formats a
  dedicated default rule of gitleaks already finds (AWS access key ids, GitHub, Slack, Stripe, private
  keys…). Each leak became a *secret* issue and a *SAST* twin, and triaging the secret left the twin open:
  it could still fail the gate, weighed on the score and counted its OWASP category twice. Both groups are
  now left out unless **Include them anyway** is ticked — for an installation whose scans run no secrets
  step — and the screen says how many. The other 23 rules of `generic/secrets/security/` — a bcrypt hash,
  credentials in a URI, an AWS secret key… — are still imported. A set imported before keeps
  those rules until the next import, whose activation counts the issues they leave behind as any
  activation does. The import's audit entry now carries the licence digest before the languages, which a
  selection of eleven languages had pushed past the entry's 255 characters.
  `POST /api/v1/rule-sets/catalogue` takes `includeGitleaksDuplicates`, `false` when absent, and
  `GET /api/v1/rule-sets/catalogue` answers `gitleaksDuplicates` ([rule sets](../administration/rule-sets.md#from-the-upstream-catalogue)).
- **An OWASP category reads clean only where every target's newest scan examined it.** The grid read a
  category measured as soon as any target in scope had a scan: a project of images alone showed A05 and
  A07 *nothing found*, though an image's scan looks for neither secrets nor misconfiguration, and a
  repository whose secrets step failed showed A07 clean all the same. Each target now carries what its
  newest finished scan examined — the types its steps produced and the languages its code-analysis rules
  read — and a category is measured over a scope only when every target that can be examined for it was;
  one that was not makes it *not measured*, and the line says how many and why. A target nothing can
  examine for a category (an image, for secrets) is left aside, and open findings are counted whatever
  examined the target. Code analysis is credited per repository and per language, in the grid and in the
  monthly compliance record, and the weekly record reads the same rule. A category that read *nothing
  found* before the upgrade may read *not measured* after it: nothing had examined it.
- **The VEX documents no longer state what nobody decided.** The OpenVEX aggregate looked for
  `false_positive` and `accepted_risk`, statuses that never existed: every approved `not_affected` left it
  as `affected`, and an issue under review or awaiting approval as `affected` too, where CycloneDX said
  `in_triage` and CSAF `under_investigation`. The per-target CSAF export had no case for
  `pending_approval`, so such a product appeared in no status list at all; it is `under_investigation`. A
  `not_affected` row without a justification — older or imported — was given
  `vulnerable_code_not_in_execute_path` by CycloneDX and `vulnerable_code_cannot_be_controlled_by_adversary`
  by CSAF, guessed from the spelling of whatever was there; it is now stated as under investigation, since
  nobody made that claim. And CycloneDX received OpenVEX's justification labels, which its schema does not
  accept, and answered `will_not_fix` on every `not_affected` — nothing to fix in a product that is not
  affected; its justifications are now in its own vocabulary
  ([how a triage reads in VEX](../guide/exports.md#how-a-triage-reads-in-vex)).
- **Applying the advisor's suggestion no longer fails on every finding off the KEV list.** The advisor
  suggests in VEX's vocabulary, `under_investigation` for those, and the dialog took it as the triage
  status: the status list showed nothing and the server refused the decision. It is now applied as
  *under review*.
- **An account the SCIM directory creates is no longer held on the change-password screen.** It was
  given a random password and told to change it, which its federated sessions could not do. Accounts
  the directory created on 0.10.0 or `v0.11.0-rc.1` keep the flag after the upgrade, and are still held
  there after a single sign-on: an administrator clears it for each — the audit log names them
  (`USER_CREATED`, "SCIM provisioned account: …") — with `update t_user set must_change_password = false
  where username = '…'`, since no screen clears it for an account with no password to change.
- **Concurrent audit writes could break the audit chain, and raise a false tampering alarm.** Two
  entries written at the same moment — two requests on one server, or two servers — could both chain
  onto the same predecessor; the verification then reported the chain broken, and the SIEM received
  `AUDIT_CHAIN_BROKEN`, although nothing had been altered. Entries are now written one at a time,
  across servers too (migration V66). An installation that saw an unexplained break should verify again
  after the upgrade: entries written from then on chain correctly; a break already recorded stays where
  it is, since rewriting an integrity log is what it exists to reveal.
- **The first evidence bundle of an installation without `vectispire.signing.key` answered 500.** The
  signing key created on first use joined the bundle's read-only transaction, which MySQL and PostgreSQL
  refuse to write in. It is now created outside it.
- **A Docker daemon on `tcp://` with `DOCKER_TLS_VERIFY` is spoken to over TLS.** The client read
  `DOCKER_TLS_VERIFY` and `DOCKER_CERT_PATH` and then built its connection without them, so a daemon
  listening with TLS on 2376 was sent plain HTTP and every call failed. The client certificate under
  `DOCKER_CERT_PATH` (`ca.pem`, `cert.pem`, `key.pem`) is now used; a directory missing one of them
  stops the executor with a message naming the files, rather than reaching the daemon in the clear
  ([decision 0038](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0038-deploying-on-kubernetes.md)).
- **A signed plugin whose image lives in a private registry is verified instead of refused.** The
  signature verifier asked the registry anonymously, so a registry that serves nothing to an anonymous
  pull answered "unauthorized" and the plugin was refused as `signature_unverified` — a signer problem
  on screen for a signature nobody had read. cosign is now handed, for its run alone, the credentials
  the executor's own pulls use for that registry (its Docker configuration; Vectispire stores none),
  read-only and erased with the container. A registry that still refuses — no credentials held, or the
  ones held refused — gives the new refusal `registry_authentication_required`, which says which.
- **The container guide said registry credentials were stored encrypted with `ENCRYPTION_KEY`.** They
  never were: a pull uses the Docker configuration of the executor that scans. The guide now says so,
  and how to give an executor credentials for a private registry.
- **A `git://` repository its server does not serve was retried for a quarter of an hour before failing
  as "the clone failed".** `git daemon` answers a path it does not have, or does not export, with a
  refusal of its own, which was read as an unknown failure — transient — so the scan waited one minute,
  then five, and spent its three attempts on the same answer. It now fails at its first attempt, as a
  repository absent over HTTPS or SSH always has, with `git://… could not be found.` A host that does not
  resolve, over `git://` or SSH, is still retried — the network may come back — and now says
  `… could not reach its host.` where it said `The clone of … failed.`
- **A checklist template whose workbook no sign-off could fill in was published, and found at the first
  sign-off.** A cell Vectispire writes — an answer or a comment of an item row, a header value — that
  holds the master of a shared formula (a helper filled down the comment column, typically) or an array
  formula over several cells cannot be written without breaking the cells depending on it. The sign-off
  refused it, rightly, but only once a project had answered every line: the revision stayed submitted,
  its draft could not even be exported, and the version could never be signed. Publication now runs the
  sign-off's own rendering once, with placeholder answers and nothing kept, and refuses such a version,
  naming every cell — the sign-off of a version published earlier names them all too, where it named
  the first. A version published before this release with such a cell still refuses its sign-offs:
  publish a corrected one and move the projects' checklists to it — see
  [a formula in a cell Vectispire writes](../administration/checklist-templates.md#a-formula-in-a-cell-vectispire-writes).
  Nor is a checklist **opened on, or moved to**, such a version any more: the same trial runs there, the
  cells are named on screen, and nothing is opened — no project starts a checklist that could never be
  signed. Moving a checklist away from such a version is never refused: that is the way out —
  [when the server refuses](../guide/security-checklists.md#when-the-server-refuses). The templates
  screen and the project checklist screen both name the cells in the reader's language and say what to do.
  The versions a project is offered list such a version disabled, *cannot be signed off*, its cells
  named beneath — rather than offering it to be refused once chosen.
- **A reopened issue left no trace in its triage history.** When a scan or an import found a resolved
  issue again, it reopened it and cleared a `fixed` decision with no entry: the history showed `fixed` as
  the last word on an issue standing open under review again, and the resolution it had — from when to
  when — was lost. The reopening is now an entry of its own: the triage it left (or kept, for a
  judgement that survives the return), the date the resolution it ended began, and the scan that found
  the issue again; nobody is named, since nobody decided (migration V68). A reopening before the upgrade
  stays without an entry.
- **The exceptions register no longer fails on an issue that names no target.** One excepted issue with
  neither a repository nor a container answered the register with an error — the screen, the answer to
  every review, and the evidence bundle that seals the register. The application creates no such issue,
  but the schema allows one, written by hand or restored from elsewhere. It is now listed with no target to
  a reader who sees the whole estate, and to no restricted reader.
- **The OWASP report files each finding where the OWASP grid does.** The model chose the categories
  itself, and put committed secrets under A02 while the grid on the same screen counts them in A07. It
  is now sent each finding's category as the grid places it — by type, or by the category a static
  analysis rule declares — told never to move one, and given the findings the grid places nowhere apart,
  under *Not placed by the scanners*, rather than in a category of its choosing. It is also given the
  grid's state of each category, and no longer told that a category with no finding is one no scanner
  looked at: the grid's *nothing found* says a scanner did. The PDF's "How to read this" says the same,
  and says which of the two ways a report was written: one written before this release was placed by the
  model. The `inputs` of a report (`GET /api/v1/repositories/{id}/owasp-review`) gain an
  `owasp_category` column, second, and the repository's coverage above the table.
- **A repository without an OWASP report says so.** The card showed *No findings categorized under
  this section*, which reads as a report that found nothing; and any failure to read the report, a 500
  included, was shown as no report at all. Only a 404 now means "no report yet"; anything else is an
  error.
- **The model review's switch says what it sends.** `ai_review_enabled` was labelled *Review the code
  with a local model*, with a help describing what such a review would find, and the leak warnings spoke of
  source code leaving. Nothing calls a code review: what leaves is the repository's open findings —
  identifiers, components, paths, descriptions, a description able to quote a committed line — for the OWASP
  report. The switch is now *Let a model write the OWASP report*, and its help, the provider and endpoint
  settings, the remote-endpoint acknowledgement, its confirmation and the banner say what is sent today,
  and what would be the day a code review is wired.
- **Refreshing a project's checklist, or opening a link to it, no longer answers 404.** The server handed
  the interface paths of one and two segments only; `/projects/{id}/checklist` and
  `/solutions/{id}/compliance` have three, and answered "Nothing is served at this path" unless reached by
  clicking. Every route of the interface is now forwarded, and the build checks it.
- **A template with an identifier column in front of its domain is proposed in the right columns.**
  The column left of the domain shifted every proposed column by one (control on the identifier,
  contact on the domain, KPI on the objective).
- **Following a link from one scan to another could show the previous scan.** The scan page kept the
  first scan on screen until the second answered, and if the first answer came last it replaced the
  second: the address named scan 35 while the header, the plugins and the findings were scan 34's. The
  page now clears the previous scan and cancels its request when the address changes.
- **Changing a password no longer ends on the dashboard.** An account whose password had been set by
  an administrator, following a link it had been handed, signed in, was sent to change its password and
  then to the dashboard, the link forgotten; the same happened to a change opened from the top bar or
  the account page. The change now returns to the page asked for — or the one it was opened from — and
  only to a page of Vectispire: an address pointing elsewhere is ignored.
- **A scan's count names issues, its list occurrences, and every count says what it counts.** The scan
  detail headed with *Findings* a count of issues — one per fingerprint, which carries no line — above a
  list of *findings* holding one row per place a tool reported, so a scan read "28" above 56 rows. The card
  now says *Issues* with the occurrences beneath it (*28 issues · 56 occurrences*), the list is
  *Occurrences in this scan*, and the history and the dashboard's recent scans call the same figure issues —
  as does each scan's line of the exported history PDF, which read *28 findings, 3 new, 2 resolved* and now
  reads *28 issues, …* ([scans](../guide/scans.md#reading-a-scan)). The scan pickers of the SBOM comparison
  say *7 issues*, with the reader's digit grouping, instead of a bare number; the dashboard's
  failing-targets table heads its count *Violations*, since it counts gate-policy violations, not findings;
  and the scan detail heads its occurrence list's identifier column *Identifier*. No figure changed.
- **Dates, numbers and labels read the same on every screen, in the reader's language.** A few screens
  wrote dates in the browser's locale or a hard-coded one (month first, a two-digit year, English month
  names to a French reader); every date now follows the interface's one pattern, day/month/year on a
  24-hour clock. Percentages follow each language — *50%* in English, *50 %* in French with a no-break
  space — and decimals carry the reader's decimal mark (*11,4 jours*, not *11.4 jours*). Severities,
  statuses, compliance states and frameworks are labels where screens printed the raw value (`critical`,
  `PARTIAL`, `NON_COMPLIANT`, `ISO_27001`), the EPSS screen no longer shows HTML entities as text
  (`&gt; 20%`), and the AI review's VEX suggestion `under_investigation` reads *Under investigation*. The
  last labels frozen in one language follow the language preference: the change tags of the inventory diff
  ("AJOUTÉ", "SUPPRIMÉ"…), a notification channel's state ("Configuré", "Inactif"), the "UNPROTECTED" and
  "HIGH RISK" tags of the attack surface, and the badge image's alternative text.
- **"1 scans", "1 target(s)": counts now agree with their noun**, in English and French. Forty-six
  messages — scans queued, issues to be resolved, entries missing from the audit chain, targets never
  scanned, components listed, checklist lines answered… — were written in the plural or with "(s)" and
  said so whatever the number. Each now has a singular and a plural chosen by the language's own rule: in
  French 0 takes the singular ("0 dépôt"), in English the plural ("0 repositories"). The last ones follow:
  the audit chain's verdict, a team's deletion warning, the checklist's "lines 3 still need attention"
  and the other messages naming lines, and six counted labels (blast radius, EPSS, licences, rule files).
- **The settings screen speaks French to a French reader, and its help reads as text.** Twenty-one
  settings showed the server's English label and help to a French reader — the tracker card's URL,
  account, issue type, labels and internal-URL switch, the Slack, Discord and e-mail channels, the
  notification threshold, the evidence window, target visibility, the forbidden licences, the certified
  scope and the four-eyes rule among them — and the French help of the tracker's provider still listed
  values that no longer exist; each now has its own. Seventeen English helps showed markdown asterisks
  as text (`**in place of**`); they are written without them. The provider's help now names all five
  values (`gitlab`, `github`, `jira`, `servicenow`, `none`), and the tracker account's and labels' helps
  say what ServiceNow does with them. The *Imports* window of a repository sizes its *Latest coverage*,
  *Latest test report* and *SARIF imports* headings as section titles rather than as page titles.
- **The screens name the OWASP Top 10:2021, and claim no more than the tool does.** Vectispire classifies
  against the 2021 edition only, and the menu, the coverage pages, the heatmap, the issues filter, the
  rule-set catalogue, the posture PDF and the coverage API said "OWASP Top 10" without the edition; they now
  say *OWASP Top 10:2021*. *SOC 2 Type II* — an auditor's report over a period, which no tool produces — is
  *SOC 2*; audit trails called immutable are tamper-evident; *Download Evidence Vault* downloads the
  evidence bundle. The CRA controls' titles cite Regulation (EU) 2024/2847 as adopted — Article 14(1) for
  the actively exploited vulnerabilities, Annex I Part II, Article 13 — where they followed the 2022
  proposal's Articles 10 and 11; their codes (`CRA-ART10-*`, `CRA-ART11-*`) are stored with every
  declaration and assessment, and stay. The OpenAPI document's descriptions moved with them; no field did.
- **The licences of the interface now ship with it.** `ng build` writes the notices of the npm
  packages it bundles (Angular, Optimus UI, chart.js…, mostly MIT) beside the `browser/` folder, and
  only that folder reached the jar and the image; the MIT notice of the shell (Sparked, PrimeTek's
  Sakai ported to Optimus UI — copied code, not a package) shipped nowhere either. Both are now in the
  jar under `static/licenses/` (`3rdpartylicenses.txt`, `sparked/LICENSE.md`), `NOTICE` names the
  shell, and the build refuses a bundle that lost either.

### Performance

- **Two issue columns are indexed (migration V90).** `t_issue.ticket_ref`, which the tracker webhook looks
  up at every delivery and the ticket sweep reads for issues carrying none, and `t_issue.triage_expires_at`,
  which the maintenance tick reads for the review dates passed: both read the whole table before.
- **The dashboard's maturity ranking no longer reads the estate's SBOMs at every load.** Its licence
  term — five points a refused licence, the same as on each target's scorecard — was counted from the
  whole licence inventory each time the page opened: every scan's SBOM parsed and every component row
  read, for a reader granted five targets as for an administrator. Measured on two hundred targets of two
  scans and 250 components each, a load cost about 420 ms; it now costs 30 to 50 ms. Each target's
  licences are counted once and counted again only when its scans change — a new scan, an SBOM removed by
  the retention purge, a target deleted — and a licence policy change applies at the next load. The
  ranking's scores are unchanged, with one precision: when two scans of a target declare the same
  component under different licences, the newer scan's licence is now the one kept, on the ranking and
  on the licence inventory alike, where it used to depend on the order the scans were read in.
- **The portfolio scorecard and the licence screen no longer read the estate's history for what those
  tallies already count.** The portfolio scorecard's licence term, the licence summary of the whole
  estate and the evidence bundle's licence summary are counts by licence, now taken from the same
  per-target tallies as the ranking; the scans attached to no target are tallied together and count, as
  before, for a reader who sees the whole estate only. A reader granted some targets has their licence
  inventory read from their targets' scans alone, where every scan, component and licence finding of
  the installation used to be read and then narrowed. On the same estate, each of these calls cost 340
  to 840 ms, for either reader; warm, the portfolio scorecard now costs 40 to 55 ms, a summary about 20
  and a restricted reader's inventory about 25. An administrator's licence inventory and licence
  conflicts over the whole estate still read every scan's SBOM and every component row, since they list
  one row per component of every scan, but only the columns they need: 220 to 350 ms instead of 380 to
  620. The answers are unchanged — the same entries, counts and score for an administrator and for a
  restricted reader — with one precision: when a component the SBOM does not declare has rows in two
  scans of a target with different package URLs, the older row's is now the one shown, where it
  depended on the order the database returned the rows in.

## 0.10.0 — 2026-10-01

Read **Before you upgrade** first: five of its points stop something working
until an operator acts, on purpose.

### Before you upgrade {#before-you-upgrade-0100}

**SIEM signature identifiers are renamed from `ZAN-SEC-nnn` to `VECTI-SEC-nnn`, all at once.** The
number and the meaning of every event stay the same; only the prefix changes, and no event carries
the old one any more — not even those still queued when you upgrade, since the identifier is
written when an event leaves. **A correlation rule, alert or dashboard filtering on `ZAN-SEC-` stops
matching, without any error.** Before upgrading, change each one to the new prefix, or to match both
while you roll out. The CEF `signatureId`, the syslog `MSGID` and the webhook's JSON all carry it.
See [SIEM](../integrations/siem.md#event-catalogue).

| Before | From this version | Event |
|---|---|---|
| `ZAN-SEC-002` | `VECTI-SEC-002` | Actively exploited vulnerability (KEV) detected |
| `ZAN-SEC-003` | `VECTI-SEC-003` | Security gate refused a build |
| `ZAN-SEC-005` | `VECTI-SEC-005` | Finding settled by triage |
| `ZAN-SEC-006` | `VECTI-SEC-006` | MFA backup code consumed |
| `ZAN-SEC-007` | `VECTI-SEC-007` | Sign-in failure ceiling reached |
| `ZAN-SEC-008` | `VECTI-SEC-008` | MFA failure ceiling reached |
| `ZAN-SEC-009` | `VECTI-SEC-009` | Bearer token failure ceiling reached |
| `ZAN-SEC-010` | `VECTI-SEC-010` | Account privileges or credentials changed |
| `ZAN-SEC-011` | `VECTI-SEC-011` | Team access grant changed |
| `ZAN-SEC-012` | `VECTI-SEC-012` | API key issued |
| `ZAN-SEC-013` | `VECTI-SEC-013` | API key revoked |
| `ZAN-SEC-014` | `VECTI-SEC-014` | Agent declared or its credentials changed |
| `ZAN-SEC-015` | `VECTI-SEC-015` | Agent result refused: attestation did not verify |
| `ZAN-SEC-016` | `VECTI-SEC-016` | Four-eyes triage request approved |
| `ZAN-SEC-017` | `VECTI-SEC-017` | Four-eyes triage request refused |
| `ZAN-SEC-018` | `VECTI-SEC-018` | Audit log integrity verification failed |
| `ZAN-SEC-019` | `VECTI-SEC-019` | Security-relevant setting changed |
| `ZAN-SEC-020` | `VECTI-SEC-020` | Agent sealing key refused: signature or generation did not verify |
| `ZAN-SEC-021` | `VECTI-SEC-021` | Analysis plugin registered, changed or activated |
| `ZAN-SEC-022` | `VECTI-SEC-022` | SARIF import source declared or changed |
| `ZAN-SEC-023` | `VECTI-SEC-023` | SARIF import refused: undeclared source, scope or tool |
| `ZAN-SEC-024` | `VECTI-SEC-024` | Checklist template version published or retired |
| `ZAN-SEC-027` | `VECTI-SEC-027` | Report import refused: undeclared source, kind or scope |
| `ZAN-SEC-999` | `VECTI-SEC-999` | SIEM connector health check |

**Delegated scans stop until each delegating agent is updated and has a pinned signing key.**
An agent in `delegated` credentials mode receives a repository's SSH key or HTTPS token sealed for
its sealing key. That key is now accepted only when the agent signs it with the Ed25519 key an
administrator pinned ([decision 0031](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0031-a-sealing-key-is-believed-only-on-the-pinned-key.md)),
and no credential is ever sent in the clear, over TLS or not. Until an agent is updated **and** its
signing key is pinned, it claims no scan that needs a credential — those scans wait, pending and
costing no attempt, for an executor that can take them. Agents in `local` mode, image scans and
repositories without a credential are not affected. Before upgrading: pin each delegating agent's
signing key on the **Agents** screen, then update the agents. See
[Agents](../administration/agents.md).

**Attempts counted by withheld claims are given back once, at the first start.** Before this
version each poll of such an agent took a scan needing a credential — one attempt — and put it
back, so a scan nothing had tried could fail as "lease exhausted" at its first real takeover. On a
database with a `delegated` agent, the waiting scans of repositories carrying a credential that no
agent was ever handed (no `AGENT_CREDENTIAL_SENT`) have their attempts reset to 0, recorded once — by one instance, when several start together — as
`SCAN_ATTEMPTS_REPAIRED`. Not touched: a scan delivered at least once, running, completed or already
failed — run a failed one again by hand — image scans, and repositories without a credential.

**Secrets reach the containers as files, not as environment variables.** The shipped
`docker-compose.yml` now hands `ENCRYPTION_KEY`, the database passwords, the bootstrap password,
`VECTISPIRE_SIGNING_KEY` and the OIDC client secret over as Compose secrets under `/run/secrets/`:
a container's environment is readable by anything that can inspect it through the Docker daemon.
If you run your own composition or manifests, move these to files the same way
(`ENCRYPTION_KEY_FILE`, `spring.config.import: optional:configtree:/run/secrets/`). Your `.env`
must declare `VECTISPIRE_SIGNING_KEY` and `VECTISPIRE_OIDC_CLIENT_SECRET`, empty if unused:
Compose stops with the variable's name rather than dropping a signing key an installation was
using, because a replaced key makes every document already signed unverifiable.

**The database is no longer published on the host.** The `127.0.0.1:3306` port mapping is gone
and the database sits on an internal network. A tool that connected to it from the host needs
`docker compose exec` or a network of its own.

**Every request body has a ceiling.** 1 MB by default (`VECTISPIRE_MAX_BODY_DEFAULT`); routes
with their own keep it: VEX 16 MB, SARIF imports 32 MB, rule-set uploads 64 MB, agent results
256 MB. A client sending a larger body to an ordinary route now gets a 413.

**The KEV feed is CISA's catalogue, read from the network.** It was a list of ten records typed
into the code; the control plane now reads `known_exploited_vulnerabilities.json` every six hours
and from the **Threat Intelligence** settings tab, and a scan asks the stored copy instead of
downloading it. The control plane needs to reach `www.cisa.gov` — or set `VECTISPIRE_KEV_URL` to a
mirror (and `VECTISPIRE_KEV_ALLOW_PRIVATE=true` if it is on a private network), see
[Configuration](configuration.md#threat-intelligence). The upgrade empties the old feed: until the
first synchronisation, the status says *never synchronized* and a scan marks nothing as actively
exploited. That first synchronisation also **un-flags** open issues whose CVE the catalogue does not
list, including those the typed-in list had flagged.

**Scans need a host directory mounted at the same path — the shipped composition now makes one.**
The scanners are containers the Docker daemon starts, and it resolves what it mounts into them on
its own host; the composition kept the scans' workspaces in the control plane's own `/tmp`, so every
scanner received an empty directory and **no scan of the shipped `docker-compose.yml` ever
succeeded**. It now mounts `VECTISPIRE_WORK_DIR` (default `/var/lib/vectispire/work`, some 3 GB for
the vulnerability database) at the same path and prepares it with a one-shot `work-dir` service;
`docker compose up` does it, nothing to do but have the disk. If you run **your own composition or
manifests**, mount a host directory at the same absolute path and set
`JDK_JAVA_OPTIONS=-Djava.io.tmpdir=<path>` — see [Installation](../getting-started/installation.md)
and [Configuration](configuration.md#scan-workspaces). Scanners now run as the workspace's owner
rather than as root, which could not read it.

**Images built from the `Dockerfile` run as 1000:1000**, like the published ones. If you built your
own and its audit mirror volume already exists, hand it over once:
`docker run --rm -v vectispire_audit:/a alpine chown -R 1000:1000 /a`.

**SSH clones with a deploy key work through the composition — and it no longer mounts your
`~/.ssh`.** Through the shipped `docker-compose.yml` no such clone had ever succeeded: the images
have no account for their user, the home was `/`, and the known-hosts file could not be created
(*"The known-hosts file could not be prepared: /.ssh"*, shown as *"The clone of … failed."*).
Behind that, the host-key check refused every host it had not met before (*"Server key did not
validate"*) — outside the composition too, unless the host was already in the running user's
`~/.ssh/known_hosts`. Now a first contact is recorded and a changed key refused, the process's home
is `$VECTISPIRE_WORK_DIR/home` (the agent's under `$VECTISPIRE_AGENT_WORK_DIR`), and the
`${HOME}/.ssh` mount is gone, with `VECTISPIRE_HOST_SSH` now `false` in the composition. What to do:

- Nothing, if your private repositories carry a deploy key: `docker compose up` creates the home.
- If you relied on the mount — only images you built from the `Dockerfile` ever read it — attach a
  deploy key to each of those repositories on the **SSH keys** screen. A `local` agent of the
  `with-agent` profile clones with `$VECTISPIRE_AGENT_WORK_DIR/home/.ssh`, empty unless you put a
  dedicated key there.
- **Your own composition or manifests:** add `-Duser.home=<work dir>/home` to `JDK_JAVA_OPTIONS`.
  Without it, the images now fall back to `HOME=/home/vectispire`, which a plain `docker run` can
  write but which is lost with the container — hosts recorded there are met again as new.
- **Outside a container,** a clone with a key no longer reads the running user's `~/.ssh/config`:
  a `Host` alias, `Port` or `ProxyJump` there stops applying to it. Put the real host and port in
  the repository URL. Hosts already in `~/.ssh/known_hosts` stay checked against it.

See [Over SSH: the forge's host key](../guide/repositories.md#ssh-host-keys) for pinning the keys
in advance.

**EPSS scores come from FIRST's daily file, and scans no longer call `api.first.org`.** Each scan
used to send the CVE it had found to FIRST's API — which told a third party what each repository was
vulnerable to — and on an estate without outbound access every score stayed unknown. The control
plane now downloads `epss_scores-current.csv.gz` once a day and from the **Threat Intelligence**
tab, stores it (some 380,000 rows, a few seconds on MySQL and PostgreSQL), refreshes the open
issues' scores from it, and scans read the stored copy. It needs to reach
`epss.empiricalsecurity.com` — or set `VECTISPIRE_EPSS_URL` to a mirror (and
`VECTISPIRE_EPSS_ALLOW_PRIVATE=true` on a private network), see
[Configuration](configuration.md#threat-intelligence); an allow-list that opened `api.first.org` for
scans can close it. Until the first synchronisation, which the first maintenance turn runs half a
minute after the start, a new finding gets no EPSS score — unknown, not zero — and scores already
on issues stay until the file replaces them.

**A permanent failure no longer retries; transient ones wait 1, then 5, then 15 minutes.** A scan
that could not run — on an agent or on the built-in worker — fails at once, on its first attempt and
with the reason, when another attempt would meet the same refusal: a host key that changed, an
authentication refused, a repository, a branch or a sub-path that is not there, a credential that
will not open, a URL the clone refuses. Anything else — the network, a timeout, a daemon that did not
answer, a lapsed lease — goes back to the queue with the attempt counted and cannot be claimed again
for one minute after the first attempt, five after the second, fifteen after any later one
(`VECTISPIRE_SCAN_RETRY_DELAYS`, see [Configuration](configuration.md#scan-queue)), and fails at the
third. Before, a lone agent retook the scan it had just reported at its next poll and spent the three
attempts in seconds; the built-in worker failed a scan for good at its first error, with the raw
message. A sub-path the clone does not hold now fails the scan before any scanner runs, where each
analyser used to report it.

**Signing a checklist off needs the signing key.** The sign-off now renders and signs the checklist's
document in the same transaction. An installation with neither `ENCRYPTION_KEY` nor a configured
`vectispire.signing.key` answers 412 there, as every other signed export already did — and a sign-off
that cannot be signed is not recorded. See [Security checklists](../guide/security-checklists.md).

**A checklist line on static analysis reads "no data" until each repository is scanned again.** A
line on `builtin:sast`, `builtin:quality` or a plugin now counts a repository as examined only where
the analysis read the tree's languages, judged on what the scan recorded: its census and, from V58,
the languages of the SAST rules its task carried. No earlier scan recorded the latter, so every such
line measures `languages_unrecorded` until the next scan of each repository, and an automatic *yes*
Vectispire gave there is withdrawn at the next measurement. Then, on an installation with only the
bundled rules — one Python pattern — a Java or JavaScript repository measures `language_not_analysed`:
install a rule set covering its languages (Rule sets, *import from the catalogue*) and scan again. A
line that passed before because its rules found nothing in code they could not read was not measuring
anything. See [Security checklists](../guide/security-checklists.md#measured-lines).

**Secure coding, IaC and secrets now read coverage, as vulnerabilities did — scores drop on an estate
scanned in part.** ISO 27001 A.8.28, A.8.9 and A.5.15, and the controls of the same categories in NIS 2,
DORA, PCI DSS and SOC 2, were scored on zero findings alone: ten targets with one scanned clean read
them *compliant*, beside an A.8.8 that read *non-compliant* on the same estate. They now carry A.8.8's
coverage cap — a target never scanned makes the control non-compliant, one scanned outside the
freshness window makes it partial at best, the score is at most the share of targets observed, and the
detail says so. **An estate fully scanned inside the window reads as before.** On one scanned in part,
these controls and their frameworks' scores fall at the first page load after the upgrade, and a
declaration that such a control is implemented reads *contradicted* in the statement of applicability.
The compliance progression rewrites the running month's point on its next capture and shows the fall
as *same estate, same rules, N points down*: nothing in the estate changed — the old score counted
targets nobody looked at as clean, and the months already captured keep that score. Scan the rest of
the estate, or tell whoever reads the chart before they do. See
[Compliance](../guide/compliance.md#no-data-is-not-compliant).

**A target never scanned has no security grade any more, and a portfolio, project or solution scanned
in part has its score capped — grades fall, and published badges can read *no data*.** The scorecard
subtracts what it finds from a hundred, so a repository registered and never scanned read 100, A+, on
its card and on its README badge, and a project whose only target was never scanned read the same.
Such a card now grades `NO_DATA`, with no score, and the badge reads *no data* in grey. Where only some
of the targets are scanned — the global scorecard, a project's, a solution's — the score is capped at
the scanned share: ten targets with one scanned clean score 10, F, where they read A+. A repository or
image with a completed scan keeps its grade. Nothing is stored, so the change shows at the first read;
scan the targets the new recommendation names. See
[How the scorecard grade is computed](../guide/repositories.md#how-the-scorecard-grade-is-computed).

**A plugin whose image is not signed no longer runs, unless the platform governor waives the
requirement for it.** `VECTISPIRE_PLUGIN_SIGNATURE_REQUIRED` now defaults to `true`, on the control
plane's built-in worker and on every agent. Plugins did not exist in 0.9.0, so no released installation
loses anything; a **development build** that registered a plugin without a `signature` in its manifest
sees it **refused** from the first scan after the upgrade — the scan's **Plugins** card says *refused —
unsigned*, the scan lists the failure under `plugin <id>`, its issues stay as they were, and a checklist
line on it reads *no data* (`plugin_unsigned`). Before upgrading, declare the image's signer on each such
plugin, or — while it cannot be signed — have the governor record a waiver with its justification on the
plugin's page (`PUT /api/v1/plugins/{id}/unsigned-waiver`). Setting the variable to `false` still runs
every unsigned plugin on that executor, with no trace of why; the waiver is the documented way. Why the
default moved: a registry, mirror or tag compromised upstream runs code over the source of every project
the plugin is on for, and having no network does not stop it from fabricating or hiding findings. See
[Plugins](../administration/plugins.md#running-an-unsigned-plugin) and
[decision 0017](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0017-custom-checks-as-container-images.md).

**Schema migrations V32 to V64 run at start**, on MySQL and PostgreSQL. Back up the database
first, as for any upgrade — [backup and restore](https://github.com/asmolabs/vectispire/blob/main/docs/en/BACKUP_AND_RESTORE.md).

### Changes an integration can see

- **Three new SIEM events, and the export says when it stops.** `VECTI-SEC-028` is sent to the
  collector being left when the export is switched off or pointed elsewhere — the silence used to be
  the only signal. `VECTI-SEC-029` announces a new secret of high or critical severity, once per
  issue; `VECTI-SEC-030` an issue passing its remediation deadline, once per issue, from the hourly
  turn (forwarded from a minimum severity of Medium). A correlation rule written for the retired
  `001` and `004` does not match them: they took new numbers. `GET`/`PUT /api/v1/siem/config` carry
  `tlsCaPem`, `tlsCaSubject` and `tlsCaNotAfter`, and `POST /api/v1/siem/test` accepts `tlsCaPem` —
  [SIEM export](../integrations/siem.md#event-catalogue).
- **The GitLab gate template now fails the pipeline on a red verdict.** `ci/gitlab/vectispire-gate.gitlab-ci.yml`
  shipped `allow_failure: true`, so a failed gate showed as a warning and the pipeline passed; it now
  accepts only exit `3`, which `VECTISPIRE_GATE_MODE: advisory` produces for a red verdict. A
  pipeline that relied on the old behaviour sets that variable. The template also needs
  `VECTISPIRE_GATE_VERSION`, the tag it was included at: it downloads that release's
  `vectispire-gate.sh` and runs it only at the SHA-256 it pins — it ran `ci/vectispire-gate.sh` from
  the consumer's checkout, where there is no such file. It no longer declares
  `VECTISPIRE_REPOSITORY_ID` or `VECTISPIRE_CONTAINER_ID` on its job, so a value set globally reaches
  the gate. See [CI examples](../integrations/ci-examples.md#gitlab-ci).
- **The release carries `vectispire-gate.sh` and its Sigstore bundle**, signed by the same workflow
  identity as the jar.
- **`vectispire-cli` exits `2` with the server's `detail` on a refusal**, where it exited with curl's
  `22` and printed nothing. Exit `1` is now only a red verdict; a failed or timed-out scan is `2`.
  `scan` follows the scan already waiting on a `409`; `sbom --repo-id` takes the latest *completed*
  scan, where it took the latest, which could be pending; `status`, advertised and missing, exists.
- **A scorecard can grade `NO_DATA`, with a `null` score, and carries `totalTargets` and
  `observedTargets`.** `GET /api/v1/scorecards/repositories/{id}`, `/containers/{id}`, `/global` and
  the `scorecard` of `GET /api/v1/projects/{id}/compliance` and `/solutions/{id}/compliance` answer
  grade `NO_DATA` and `score: null` when none of the card's targets holds a completed scan — they
  answered 100 and `A_PLUS`. `score` is no longer always present as a number: a client reading it as
  one must test `grade` first. `observedTargets` below `totalTargets` means the score is capped at
  that share. `SecurityGrade` gains `NO_DATA`; a client mapping the grades it knows should treat an
  unknown one as no grade.
- **The dashboard's maturity ranking can grade `NO_DATA`, with a `null` `securityScore`.** In
  `targetScoreboard` of `GET /api/v1/dashboard/posture-analytics`, a target holding no completed scan —
  its findings came from a SARIF import alone — ranks last as `NO_DATA`; it could read 100, A, at the
  head of the ranking. Its counts stay. A target never scanned carries no issue and is not listed, as
  before.
- **The dashboard's maturity ranking grades each target as its scorecard does: its scores and grades
  change.** In `targetScoreboard` of `GET /api/v1/dashboard/posture-analytics`, `securityScore` and
  `maturityGrade` are now the target's scorecard `score` and `grade` — the ones
  `GET /api/v1/scorecards/repositories/{id}` and `/containers/{id}` and the badge answer. The ranking
  had a rule of its own (100 minus 25, 10, 3 and 1 per open critical, high, medium and other; A from 90,
  B from 75, C from 50, D from 30), which read 0, F for ten open highs as for five hundred. The same
  rows read other numbers now: ten highs on a scanned target read 65, C, where they read 0, F.
  `maturityGrade` takes the scorecard's values, `A_PLUS`, `A`, `B`, `C`, `D`, `F`, `NO_DATA`, with the
  scorecard's thresholds (A+ from 95, A from 85, B from 70, C from 55, D from 40); `A_PLUS` is new to
  this field, and the document types it as that enum. A target scanned clean is now listed, at 100,
  `A_PLUS`; it was left out, having no issue. The rows keep their shape; `openCritical` and `openHigh`
  are the card's counts, `openMedium` and `openLow` are shown and not scored, and `totalResolved` and
  `targetMttrDays` are unchanged.
- **A `component_versions` line reads `no_data` (`version_unrecorded`) where the SBOM states no
  version for a declared package.** Syft writes `UNKNOWN` for a Maven dependency whose version a
  parent or a BOM manages and it does not resolve; that was judged "not an allowed version", the line
  read `fail`, and Vectispire's automatic answer wrote *no* for a module that is present. Now a package
  none of whose occurrences states a version makes its repository *no data*, the package named in the
  evidence, and an automatic *no* resting on it is withdrawn. Where some occurrences state a version,
  those judge and the others are named beside them; a stated disallowed version and a package absent
  from the SBOM still fail. `NoDataReason` gains `version_unrecorded`: a client mapping the reasons
  it knows should treat an unknown one as no data.
- **`GET /api/v1/solutions` accepts a `read` API key**, as the repository and image lists it regroups
  already did — it answered 403. A key restricted to one repository or image reads the projects
  holding it, partial, and no project through its account's grants.
- **A project's figures and filters include the container images filed in it.** Once an image is
  filed in a project, `GET /api/v1/issues?project_id=…` and `?solution_id=…` answer its issues beside
  the repositories', and the `openIssues` of `GET /api/v1/solutions` count them; each project node,
  solution node and the `unfiled` group gain `containerCount` (and projects and `unfiled` a
  `containers` list), `repositoryCount` staying a count of repositories. Nothing changes until an
  administrator files an image: every existing image starts in no project.

- **A rule-set change that would resolve open issues answers 409 unless their number is accepted.**
  `POST /api/v1/rule-sets/{id}/activate` and `POST /api/v1/rule-sets/deactivate` refuse, with the type
  `urn:vectispire:problem:rule-set-activation-loses-issues` and the members `affectedIssues` and
  `losingIssues`, a change whose rules leave behind open issues the next scan would resolve with their
  triage — unless the body carries `acceptLosing` equal to `affectedIssues`, read again at the request;
  a stale, lower or higher number is refused with the current one. A change that resolves nothing
  needs no field. `GET /api/v1/rule-sets/deactivate/impact` previews a deactivation as
  `/{id}/impact` previews an activation, and neither counts the bundled rules' issues any more, which
  never resolve. Rule sets did not exist in 0.9.0, so no integration built against that release calls
  these routes; one written against a development build since does, and must now send the number —
  [Rule sets](../administration/rule-sets.md).
- **Two new reasons for a measurement without data**, `language_not_analysed` and
  `languages_unrecorded`, in a measurement's `reason` and a repository's `status` in its evidence — a
  script matching the reasons it knows should treat an unknown one as no data, which it is.

- **A name already taken is a 409 with a type, whatever the gesture.** Creating a solution, or
  renaming one, to a name another solution holds (case aside) answered `400`; it answers `409` with the
  type `urn:vectispire:problem:solution-name-taken`. Creating a project, or renaming one within its
  solution, to a name the solution holds answered `400`; it answers `409` with the type
  `urn:vectispire:problem:project-name-taken`, as a move to such a solution already did. The `detail`
  is unchanged. Branch on the `type`, not on the status — a `400` from these routes is now a malformed
  name only (empty, too long) — [Solutions and projects](../administration/solutions-and-projects.md).
- **A compliance verdict can be `NO_DATA`.** Until a target has been scanned successfully, every control
  that reads the estate — and every framework — reads `NO_DATA` with a score of zero, which is no
  measurement, on `GET /api/v1/compliance/summary`, the framework detail, the evidence bundle's
  `01_compliance_frameworks.json` and the statement of applicability's `measured`; a target never
  scanned reads `NO_DATA` in the matrix, with no `frameworkScores`. It read *compliant* on zero findings
  nobody looked for, and ISO 27001 A.8.8 *non-compliant* on "1 target(s) have never been scanned" with
  no target registered. The SoA's `divergence` gains `UNEVIDENCED`, between `OVERSTATED` and
  `UNDERSTATED`, for a line evidenced here with nothing measured — it read `CONSISTENT`. No monthly
  capture is written for a framework with nothing measured.
- **A checklist answer names its author's kind.** Every answer in a checklist view, a line's history
  and `checklist.json` carries `answeredByKind` — `person`, or `system` for an answer Vectispire gave
  from the line's measurement — and `withdrawn`, true only on the history row by which Vectispire
  withdrew its own answer. Tell an automatic answer by `answeredByKind`, never by `answeredBy`: it
  reads `Vectispire`, a name an account may also hold. `checklist.json` is statement `form` 2 for it.
- **Every error is an RFC 9457 problem** (`application/problem+json`) with a `detail` meant to be
  shown — see [API errors](errors.md). Refusals that carried no sentence now do: an unknown route,
  405, 406, 415, an unreadable body, the sign-in refusals, the 401 of a missing or invalid
  credential (which had no body) and the 403 of a role (which had the container's
  `{timestamp, status, error, path}`). The three rate limiters answered `{"message": …}`: the
  sentence is now `detail`, and a new `retryAfterSeconds` repeats the `Retry-After` header. A
  client reading `message` must read `detail`. A URL refused before the application — by the
  security firewall (`//`, an encoded `..`) or by the servlet container (a lone `%`), which
  answered its own HTML page — is a 400 problem too.
- **A 500 no longer quotes the failure.** An error nobody wrote a message for — including one that
  used to answer 400 or 404 with a library's own words ("For input string", "No value present",
  "No enum constant …") — is a 500 whose `detail` gives a `correlationId`, logged with the error.
  The refusals Vectispire writes keep their status and their sentence.
- Granting a repository or an image that does not exist, or that the granting administrator
  cannot see, is refused with a **404**; a grant naming a missing project was a 400 and is a 404.
- An **API key restricted to a target** acts on that target only; a restriction no route would
  enforce is refused when the key is issued. A key restricted to a deleted target is revoked with
  it, and each revocation is audited under the key's id.
- Integration keys act for the account they belong to; an agent's key is confined to the agent
  routes (403 elsewhere).
- The threat-intelligence sync is audited as `THREAT_INTEL_SYNCED`, no longer `SETTING_UPDATED`;
  a change of certified scope is audited as `CERTIFIED_SCOPE_CHANGED`. A filter on the old
  operation stops finding syncs.
- Recording a gate verdict is a write: the auditor and the platform governor are refused.
- `GET /api/v1/threat-intel/status` and both sync routes answer the catalogue's version, its
  release date, the last attempt and its error; `status` is `NEVER_SYNCED`, `SYNCED` or `FAILED`.
  A sync that cannot read the catalogue answers **200** with `FAILED` and the reason, keeps the
  catalogue in use, and is audited as a failed `THREAT_INTEL_SYNCED`. `GET /api/v1/epss/cve/{id}`
  answers from the stored catalogue and EPSS file only — a **404** for a CVE neither holds.
- The same routes answer the EPSS file's state under `epss`: its status, model version, score
  date, the CVE it scores, the last attempt and its error, and `inProgress` while a synchronisation
  runs. Both sync routes read the catalogue and the EPSS file, and write one `THREAT_INTEL_SYNCED`
  entry for each. `epss_score` and `epss_percentile` leave `t_threat_intel_feed` (V45).
- An OWASP review is recorded before the model is asked: `GET …/owasp-review` may answer
  `status: running` while another request waits, and reads `failed` once the model's timeout has
  passed with nobody left to settle it.
- New finding types `plugin` and `imported`, and new fields on issues and scans (`tool`,
  `toolName`, `toolVersion`, `importSource`, a scan's `plugins[]`). The OpenAPI document in the
  repository is the contract.
- **Reachability is not computed, and says so.** An issue's `reachability` and `reachableSymbols`
  stay in `GET /api/v1/issues` and `GET /api/v1/issues/{id}`, marked deprecated in the OpenAPI
  document: always `UNKNOWN` and null, since nothing analyses the call graph. Removed where only
  the interface read them: `reachableEpssCount` and each ranked issue's `reachability` from
  `GET /api/v1/epss/priorities`, `reachability` from each target of the blast radius, the
  `reachability` key of an attack-path node's `metadata`, and `deterministic.exposure` from the AI
  advisor's answer. `POST /api/v1/ai-advisor/explain/cve/{id}` ignores a `reachability` parameter.
  In OpenVEX, a finding awaiting triage reads "Awaiting contextual triage." rather than
  "Awaiting reachability confirmation and contextual triage."
- **The AI advisor's `deterministic.activelyExploited` is `deterministic.kev`**: `LISTED`,
  `NOT_LISTED` or `UNKNOWN`, read from the stored CISA catalogue — the boolean said false before
  any catalogue had been read. `deterministic.packageName`, `currentVersion`, `targetVersion` and
  `remediation.suggestedVersion` are null when nothing is recorded, rather than "the component",
  "current" or "the fixed version", and a model's advice no longer carries a VEX justification.
- **`POST /api/v1/ai-advisor/explain/cve/{id}` no longer reads `packageName`, `currentVersion` or
  `fixVersion`**: they were printed as the advice's facts on the caller's word alone. A client still
  sending them is answered as if it had not; the route accepts no integration key. A CVE no issue
  you can see carries is explained from the stored feeds alone, and its VEX suggestion is
  `under_investigation` even when CISA lists it — it said `affected`, about an estate nothing showed
  to carry it. An issue's suggested upgrade is one command for the ecosystem its purl names (Maven,
  npm, PyPI, Cargo, NuGet, Composer, Go), with a Maven `<dependency>` only for Maven, and none when
  the purl is missing or names another ecosystem — it offered `mvn` and `npm` together whatever the
  component. Both explain routes take `language` (`en`, `fr`; English when absent, anything else a
  400): the model answers in the screen's language, where it answered in French for everyone.
- **The EPSS generation a file replaces is kept until the next one is applied** (V47,
  `epss_previous_generation`), so a scan enriched during a switch no longer finds its scores gone;
  `t_epss_score` holds two files' rows between synchronisations, some 760,000.
- **The agent protocol has a seventh call**, `POST /api/v1/agent/jobs/{id}/failure`: a scan the agent
  claimed and could not run is reported at once with its reason — requeued with the attempt counted,
  or failed at the last — instead of waiting twenty minutes for its lease to lapse. The claim's answer
  carries the `attempt` the report names; an older agent reads past it. Signed like a result when the
  agent's key is pinned, audited as `AGENT_SCAN_FAILED`. An agent of this version falls back to the
  lapse against an older control plane (404). See [Agents](../administration/agents.md#when-a-scan-cannot-run-on-an-agent).
- **The failure report takes a `kind`**, `permanent` or `transient` (V48 adds `t_scan.not_before`): a
  permanent failure fails the scan at once, a transient one waits before its next claim. Absent — an
  older agent — or unknown reads as transient. The answer adds `permanent` and `retryAt`, the instant
  the scan can be claimed again. A scan's summary (`GET /api/v1/scans`, `GET /api/v1/scans/{id}`) adds
  `notBefore`, set on a waiting scan whose last attempt could not run.
- **A scan's detail adds `examinedTypes`** (V49 adds `t_scan.examined_types`): the built-in finding
  types whose step produced in that scan, as wire names — `vulnerability`, `secret`, `iac`, `sast`,
  `quality`, `eol`, `license`. A type left out was not examined, and its issues were left as they
  were. `null` means *not recorded* — a scan from before this version, or one that never ran — and
  never *examined nothing*, which is `[]`. Plugins stay in `plugins`, in their three states.
- **A declared source states its `kinds`** (V50 adds `t_sarif_source.kinds`): `sarif`, `coverage`,
  `test_report`. A declaration without them is `sarif` alone, and every source declared before this
  version stays a SARIF source. `tools` is required with `sarif` and refused without it.
- **Switching four-eyes on needs two accounts that can publish a checklist template** — the platform
  governor, an administrator or a CISO — besides an account that can approve a triage: under
  four-eyes a template's author may not publish it. The setting is refused with a sentence saying
  so; a deployment where it is already on is not changed. See [Four-eyes](../administration/four-eyes.md).
- **Switching four-eyes on also needs two accounts that can approve** — an administrator, a CISO or
  a security champion: under four-eyes a project's checklist is signed off by an approver who wrote
  none of it, and the approver who filled one in cannot sign it. Refused with a sentence saying so; a
  deployment where the setting is already on is not changed. See [Four-eyes](../administration/four-eyes.md#signing-a-checklist-off).
- **A 409 may name its cause** in the problem's `type`, `urn:vectispire:problem:<cause>`, where a route
  refuses for several reasons that call for different gestures — the project checklists' routes do
  (`checklist-changed`, `checklist-line-changed`, `checklist-four-eyes`, `checklist-incomplete`, …),
  and so do the checklist templates' (`checklist-template-changed`, `checklist-template-not-draft`,
  `checklist-template-has-draft`, … and `checklist-four-eyes`, which means the same there — see
  [Checklist templates](../administration/checklist-templates.md#refusals-for-scripts-and-integrations)).
  A problem without a cause keeps `about:blank`; the `detail` is unchanged. A `checklist-incomplete`
  problem also names its lines as data, in a `lines` member — each line's `itemId`, `position` and
  `problems` (`unanswered`, `evidence_required`, …) — so that a client points at them in its own
  language rather than parsing the English sentence.
- **A checklist's measured lines add two 409 causes and change three routes.** A submission answers
  `checklist-measurement-contradicted` when a line is answered *yes* where its measurement fails, and a
  sign-off `checklist-measurement-changed` when a line's measurement is no longer what the submission
  stored — each naming its lines in the problem's `lines` member (`itemId`, `position`, `answer`,
  `outcome`, `reason`, and for the sign-off `submittedOutcome`, `submittedReason`). A *yes* where a
  measurement has no data needs a comment and a proof at submission: `checklist-incomplete` names them
  `comment_required` and `evidence_required`, the tokens it already had. The answer route takes an
  optional `measurementDigest`; a checklist line's view gains `rule`, and a template version's items
  and each measurement carry their `boundRule`, structured as the rules route takes it. On a draft, a
  line's `problems` and the checklist's `readyToSubmit` count what its measurement keeps from a
  submission — `measurement_contradicted` for a *yes* against a failure, the comment and proof a *yes*
  without data needs — judged as the submission judges it, so a client needs no second request to know
  whether it will pass. A measurement's evidence names each repository, `repositoryName` beside
  `repositoryId` (null for one no longer in the project). The closed vocabularies of the checklist views
  are enumerated in the OpenAPI document, and the two problems' `lines` members have their schemas
  (`ChecklistIncompleteProblem`, `ChecklistMeasurementProblem`). A SARIF import's view gains `toolKeys`
  (V53): the tool keys its runs were accepted for, a sorted list, `null` for an import accepted before.
- **A SARIF import's `tools` is a list of strings**, one `name version` per run in the report's order —
  it was one comma-joined string, on the upload's answer and on `GET /api/v1/repositories/{id}/sarif-imports`.
  A comma inside a tool's version is written as a semicolon, so a comma always separates two tools. SARIF
  imports are new in this release, so no 0.9.0 integration read the string; a script written against a
  development build that split it must read the list. **`toolKeys` is a list too**, sorted — it was the
  keys joined by commas — and stays `null`, never an empty list, for an import accepted before V53. On the same lists, a plugin activation names its
  project — `projectName`, `solutionId`, `solutionName` beside `projectId` — and a declared source its key,
  `apiKeyName` beside `apiKeyId` (`null` once the key is revoked); a scan's `plugins[].state` is enumerated
  in the OpenAPI document: `produced`, `not_applicable`, `absent`, `refused` — the last with `refusal`
  (`unsigned`, `signature_unverified`); a produced one carries `signature` (`verified`, `waived`,
  `not_required`). A plugin carries `unsignedWaiver` (`null` for none), set and withdrawn through
  `PUT` / `DELETE /api/v1/plugins/{id}/unsigned-waiver`; a scan's task carries `runsUnsigned` with each
  plugin. Two reasons join a checklist measurement's `no_data`: `plugin_unsigned`,
  `plugin_signature_unverified`. Two audit operations, `PLUGIN_SIGNATURE_WAIVED` and
  `PLUGIN_SIGNATURE_WAIVER_REVOKED`, both signalled as `VECTI-SEC-021`.
- **A new key scope, `report_import`**, never granted by default: the scope of the coverage and
  test-report uploads, apart from `sarif_import` so that a key sending a coverage figure never deposits
  findings.

### New

- **A syslog-over-TLS collector can pin its own CA.** Pasted in PEM on the SIEM card, it replaces the
  Java runtime's trust store for that connection alone — no more `cacerts` mounted over the JVM's,
  which made every outbound TLS connection trust the private CA too. Only a current CA certificate is
  accepted; hostname verification stays on — [SIEM export](../integrations/siem.md#tls).
- **One project on its own: its read, its compliance and score, its consolidated SBOM.**
  `GET /api/v1/projects/{id}` reads one project as its node in the tree describes it, its solution
  named. `GET /api/v1/projects/{id}/compliance` and `GET /api/v1/solutions/{id}/compliance` run the
  estate's evaluation over the scope's targets only — same controls, same caps, `NO_DATA` when none of
  them was scanned — with the portfolio scorecard computed the same way. `GET
  /api/v1/projects/{id}/components` merges the components of the newest completed scan of each
  repository and image by package URL and version, naming the targets carrying each and what was read
  of every target (`listed`, `empty`, `absent`, `never_scanned`, and `complete`), and `GET
  /api/v1/cyclonedx/projects/{id}/cyclonedx-vex.json` renders it as CycloneDX 1.5 with the project's
  VEX, `compositions` saying whether it is complete. The first three accept a `read` key, the document
  an `export` key. Each follows the tree's rule: a project seen in part is computed over that part and
  says `partial`; one seen not at all answers `404` like one that does not exist —
  [Solutions and projects](../administration/solutions-and-projects.md#one-project-on-its-own-its-figures-compliance-and-components).

- **Container images can be filed in projects** (V59 adds `t_container.project_id`), like
  repositories: at most one project each, filed, moved and taken out by an administrator through
  `PUT` / `DELETE /api/v1/projects/{id}/containers/{containerId}`, audited as
  `PROJECT_CONTAINERS_CHANGED`. **A grant on a project now covers its images too**, resolved at each
  request: an image filed in the project is visible to the project's holders at once, and stops being
  visible through that grant the moment it leaves. The tree lists each project's images and the
  unfiled ones; a project's move carries them; deleting a project returns them to no project; a team
  granted a project is notified of its images' scans. `GET /api/v1/containers` names each image's
  project (`projectId`, `projectName`), and **Containers** shows it with a link into the tree, where
  images are filed with the same dialogs as repositories. Checklists still measure a project's repositories only —
  [Solutions and projects](../administration/solutions-and-projects.md#what-stays-repository-only).

- **The languages detected in a repository are kept.** Every repository scan counts its tree's
  languages and keeps them; `GET /api/v1/repositories` gives each repository `detectedLanguages` from
  its newest completed scan (`null` when unknown, `[]` when none), and each project of
  `GET /api/v1/solutions` the union over the repositories the caller sees, with `languagesUnknownFor`.
  They are spelled as a plugin manifest declares its `languages` —
  [Plugins](../administration/plugins.md#the-languages-detected-in-a-repository).
- **Vectispire answers the lines it measures** (V56 adds `answered_by_kind` and `withdrawn` to
  `t_checklist_answer`). On a draft checklist, a line bound to a rule is answered *yes* when its
  measurement passes and *no*, with the measurement as its comment, when it fails — when a scan
  completes or a SARIF, coverage or test report is accepted for one of the project's repositories, and
  when the checklist is opened, moved or reopened; no data answers nothing, and withdraws an answer of
  Vectispire's that rested on data it no longer has. The author is Vectispire, no account: marked
  *automatic* on the screen, in the history, the `Evidence` sheet and `checklist.json`, audited as
  `CHECKLIST_ANSWERED` with no user. A person's answer is never replaced; Vectispire replaces its own
  only when what it states changes — its value, or its comment carrying the figures — so a new scan
  measuring the same thing writes nothing. Submitting
  and signing off are unchanged — people, under four-eyes, and a *yes* on a line asking for a proof
  still needs it. **On by default**: the platform governor's setting `checklist_auto_answer` returns to
  answers by people only. Checklists already in draft are answered at their project's next scan, import
  or opening. See [Security checklists](../guide/security-checklists.md#automatic-answers).
- **The measured lines of a checklist answered as measured, in one act.**
  `POST /api/v1/projects/{id}/checklists/{revision}/answers/as-measured`, body
  `{ edition, lines: [{ itemId, measurementDigest }] }`, on a draft: each line named — as shown, with
  the digest read — that is unanswered, still on that evidence and passing is answered *yes* by the
  caller, resting on that measurement — the one click of a measured line, for every line shown at once,
  each answer a row of its history and a `CHECKLIST_ANSWERED` entry of its own. Lines already answered,
  named lines whose evidence moved, passing lines not named, lines without data and failing lines —
  whose *no* needs a comment a person writes — are left alone and returned in `skipped` with their
  reason (`already_answered`, `measurement_changed`, `not_shown`, `no_data`, `needs_comment`). The whole-project
  guard of every checklist route; anything written since the edition read refuses the act
  (`checklist-changed`). See [Security checklists](../guide/security-checklists.md#measured-lines).
- **A signed-off checklist is a signed document** (V55 adds `t_checklist_document`).
  `GET /api/v1/projects/{id}/checklists/{revision}/document` returns a zip: `checklist.xlsx`, the
  organisation's own workbook with only the answer, comment and header cells written and an `Evidence`
  sheet added, and `checklist.json`, the same statement machine-readable — each with a detached
  signature when the revision is signed off. That package is rendered and signed inside the sign-off
  and served as stored, so next year's download is the document that was signed; a draft or submitted
  revision renders on request, unsigned, and says so. `@AcceptsApiKey(EXPORT)`, audited
  `CHECKLIST_EXPORTED`. Verify with
  `cosign verify-blob --key vectispire-signing-key.pub --insecure-ignore-tlog=true --signature checklist.xlsx.sig checklist.xlsx`
  — [Security checklists](../guide/security-checklists.md).
- **Checklist lines measured by the evidence that ran** (V54 adds `t_checklist_measurement`). A security
  lead binds a rule to a draft's line (`PUT /api/v1/checklist-templates/{slug}/versions/{ordinal}/rules`,
  on the `revision` read, audited `CHECKLIST_TEMPLATE_RULES_BOUND`): dependency analysis, a findings
  threshold over built-in steps, plugins or imported tools, coverage, a test suite passed, or component
  versions from an explicit list — each with its maximum age (required, 1 to 366 days) and its own
  parameters, part of the line's content digest and carried like its proof requirement.
  `GET /api/v1/projects/{id}/checklists/{revision}/measurements` shows each bound line's measurement —
  pass, fail or no data with its reason (`never_examined`, `step_absent`, `examination_unrecorded`,
  `stale`, `not_applicable_anywhere`, …), never a pass by default — beside the answer. The submission
  measures again and refuses a *yes* against a failure; the sign-off measures again and is refused when
  a measurement changed since the submission, and freezes the rest with the revision. Vectispire
  never answers: an answer may rest on a measurement the person read, and stays theirs. **A
  repository's scans from before V49, and a source's SARIF imports from before V53, read as
  `examination_unrecorded`** — nothing recorded whether they looked — until its next scan or upload.
  On the template screen a security lead binds a draft's line to its rule, the line's KPI text
  beside the parameters and the rule in words beside both, a *secrets at zero* preset included, and
  saves the lines changed together; the auditor and a published version read each line's rule. On a
  project's checklist each bound line shows its measurement — met, not met, or no data with its
  reason in words — as of when, its figures and each repository's evidence on demand; a met or not-met
  line offers to answer as measured in one click, resting on the measurement read. The page says
  whether the measurements are live or frozen by the sign-off, and **Submit** stays greyed out, with
  the lines named, while a measurement keeps the revision back — a *yes* contradicted, or a *yes*
  without data missing its comment or proof —
  [Security checklists](../guide/security-checklists.md#measured-lines).
- **What proof a checklist line asks for is set on the template's draft**
  (`PUT /api/v1/checklist-templates/{slug}/versions/{ordinal}/evidence`, on the `revision` read): for
  each line, `none`, `link_or_file` or `file`, and for a proof that expires, its validity in months
  (1–120). Until now every imported line asked for none, so no proof was ever required at submission.
  The requirement is part of what the line asks: a line whose requirement moved is *changed* against
  the previous version, and a project's answer carried onto it waits for confirmation. Confirming a
  layout again keeps each line's requirement, and a new workbook's line takes the previous version's
  under the same key; deriving a version carries them. Audited `CHECKLIST_TEMPLATE_EVIDENCE_SET`. The
  draft's screen sets it line by line, in the **Proof asked** column of the items read, and sends only
  the lines changed — [Checklist templates](../administration/checklist-templates.md#4-say-what-proof-each-line-asks-for).
- **Project checklists, answered by people** (V52 adds `t_checklist`, `t_checklist_answer`,
  `t_checklist_evidence`, `t_checklist_file`). A project's checklist is opened on a published template
  version (`POST /api/v1/projects/{id}/checklists`), answered line by line — every answer kept, with
  its author and instant — proven by links and files (25 MB, served back only as downloads),
  submitted, returned, signed off by an approver, reopened, or moved to a newer version with its
  answers carried: current where the line did not change, awaiting confirmation where it did. Only a
  caller who sees the **whole** project reads or writes it; anybody else is answered 404. Every write
  names the `edition` read. Audited `CHECKLIST_*`; a sign-off is sent to the SIEM as `VECTI-SEC-025`, a
  refused sign-off or a return as `VECTI-SEC-026`. Deleting a project deletes its checklists; the audit
  entries stay. The screens come with the interface's half of this lot.
  `GET /api/v1/projects/{id}/checklists/context` names the project and its newest revision for a page
  that has no checklist to show yet; the list and the offered versions stay bare arrays.
- **Coverage and test reports from declared sources.** A pipeline sends a JaCoCo, Cobertura or lcov
  coverage report (`POST /api/v1/repositories/{id}/coverage-imports?format=…`) or a JUnit report — one
  XML file or a zip of them (`…/test-report-imports`) — with a `report_import` key its source is
  declared for. The figures are kept, never the document; an empty report is refused rather than
  recorded as zero, and nothing opens or resolves an issue. Audited `COVERAGE_IMPORTED`,
  `TEST_REPORT_IMPORTED` and `REPORT_IMPORT_REFUSED`, the refusal sent to the SIEM as `VECTI-SEC-027`.
  `scripts/vectispire-cli.sh` gains `coverage` and `test-report` — [Importing coverage and test reports](../administration/plugins.md#importing-coverage-and-test-reports).
- **The scan page shows which steps examined the tree.** A *What this scan examined* card lists the
  built-in steps that produced and those that did not look — failed, or not run for that target —
  so a clean list of findings reads as clean only for the steps that ran. Scans from before this
  version say *Not recorded* until the target is scanned again — [Scans](../guide/scans.md#reading-a-scan).
- **Solutions and projects**: a solution holds projects, a project references repositories, and a
  grant may name a whole project — [Solutions and projects](../administration/solutions-and-projects.md).
- **A project moves to another solution** (`solutionId` on `PATCH /api/v1/projects/{id}`), with its
  repositories, grants, checklists, plugin activations and SARIF sources; nobody's access changes. A
  name the target solution already holds is refused with 409 `project-name-taken` —
  [Solutions and projects](../administration/solutions-and-projects.md#moving-a-project-to-another-solution).
- **Analysis plugins**: third-party analysers packaged as container images, registered by the
  platform governor, switched on per project, run confined like the built-in scanners, only when
  a language they declare is present. An image declares its signer; the signature is verified
  before the pull, and a plugin that declares none is refused unless the governor waived the
  requirement for it, in writing (V60) — `VECTISPIRE_PLUGIN_SIGNATURE_REQUIRED`, on by default.
- **SARIF imports** from declared internal sources (a CI job, an on-premise SonarQube), each bound
  to one restricted key and one scope, with the provenance kept on every issue —
  [Plugins and SARIF imports](../administration/plugins.md). Gate policies count plugin and
  imported findings only when they say so (`include_plugins`).
- **Git over HTTPS** with a managed token bound to one host, beside SSH keys;
  `VECTISPIRE_GIT_ALLOWED_HOSTS` restricts where anything is cloned from.
- **SIEM export** over syslog UDP, TCP or TLS (RFC 5424, CEF), sent after commit —
  [SIEM export](../integrations/siem.md).
- **Parallel scans on an agent**, 1 to 16 at once (`max_concurrent`), counted by the database.
- **One vulnerability database per host**, downloaded once under a lock and shared read-only by
  every scan instead of once per scan (some 3 GB), in `VECTISPIRE_VULNERABILITY_DB_DIR`; the matcher
  now runs with no network.
- **Resetting an agent's sealing key** from the Agents screen, for a host whose clock was put back
  or a key suspected of having leaked.
- Single sign-on records the provider's second factor and may require it
  (`VECTISPIRE_OIDC_REQUIRE_MFA`); Vault Transit may hold the encryption key.
- **Signing in through single sign-on returns to the page asked for**, filter included, instead of
  the dashboard — and only to a page of this application: the sign-in screen forwards a return
  address it would follow itself, and the control plane checks it again before keeping it.
- **The screens no longer show reachability**, which nothing computes: the issues list loses its
  reachable / unreachable tags, the issue detail its reachability panel, the EPSS page its
  "reachable and weaponised" card and its column, the blast radius its column. The scorecard
  charges every critical 8 points, the EPSS ranking is CVSS × EPSS with KEV on top, and the
  attack paths no longer admit or flag a node on it — no figure an installation has shown moves,
  since every issue read `UNKNOWN`. The AI advisor says the exposure was not assessed.
- **The AI advisor no longer invents exploitation figures.** Explaining a CVE the estate does not
  carry showed an EPSS probability of 75 % for every CVE, and "actively exploited" for two
  identifiers typed into the code; a listed CVE without a score read 85 %. It now shows the KEV
  listing and the EPSS score the stored feeds hold, and says "unknown" when they hold nothing —
  before the first synchronisation, for instance. The impact sentences nobody had looked up
  ("a remote attacker may execute arbitrary code") are gone, no upgrade is proposed without a
  recorded fixed version, and the EPSS page no longer shows a percentile of 0 for a CVE the file
  does not score.
- **The bundled rules no longer pile up in the work directory.** Each start of the control plane
  or of an agent unpacked them to a new `vectispire-bundled-rules-*` directory and none was ever
  removed. The directory now goes when the process stops, and the first start of this version
  sweeps what earlier ones left: only directories of that name, owned by the process's user, older
  than the process and held by no running one.

### Security

This release closes the findings of the security review of 2026-09-26 and its follow-ups —
authentication limits under concurrent attempts, single sign-on linking, SSRF and parser
differentials on clone URLs, bounded outbound reads, audit and SIEM completeness, and the
agent's sealing key. Jackson is raised above the Spring Boot BOM for GHSA-q4xh-88c3-wmh7 (High) and
two related advisories, on the control plane **and the agent**, whose own SBOM is now scanned in the
pipeline — it was not, and sat on an advised version unseen. The `cosign verify-blob --key` commands
the product and the compliance guide hand out now carry `--insecure-ignore-tlog=true`: without it,
cosign looked for the signature in a transparency log Vectispire never publishes to and refused every
export. Build dependencies and plugins are now verified against signatures and
checksums. The detail is in the commit history and in the
[decision register](https://github.com/asmolabs/vectispire/tree/main/docs/architecture/en/decisions).
