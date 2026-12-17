# Personal data in Vectispire 2 (GDPR)

What Vectispire 2 — the Rust control plane — keeps about people, why, for how long, and how a person's data
is erased or handed over. Written for the operator and for the data protection officer (DPO) who keeps the
record of processing activities (GDPR art. 30). It describes the code as it is; the design behind it is in
[`vectispire-rust/ARCHITECTURE.md`](../../vectispire-rust/ARCHITECTURE.md) ("Personal data: erasure and
retention").

Vectispire is a security control plane: it scans repositories and images and tracks what it finds. **The
people it knows about are its own users** — the accounts of the security, development and audit teams.
It does not collect data about the customers of the applications it scans, and it does not read the
authors of commits: secrets are searched with `gitleaks --no-git`, on the files, not on the history.

The operator who installs Vectispire is the controller. Vectispire stores everything in its own database
(MySQL or PostgreSQL) and in two optional copies the operator configures: the audit mirror
(`VECTISPIRE_AUDIT_MIRROR`) and the SIEM.

## 1. Record of processing

| Processing | Purpose | Legal basis (to be confirmed by the controller) | Data subjects |
|---|---|---|---|
| Accounts and sign-in | let the teams sign in, with a password, single sign-on (OIDC) or a SCIM directory; second factor | contract / legitimate interest (access to an internal tool) | users |
| Protection of sign-in | throttle password guessing, recognise a known client, end sessions | legitimate interest (security of the service, GDPR art. 32) | users, and whoever tries to sign in |
| Audit log | prove who did what — triage, approvals, administration — in a chain whose tampering is detected | legal obligation or legitimate interest (accountability: NIS 2, DORA, ISO 27001, CRA evidence) | users, and whoever tries to sign in |
| Attribution of decisions | who triaged an issue, approved a rule, signed off a checklist, imported a report | legitimate interest (four-eyes, evidence) | users |
| Account requests (four-eyes) | a second administrator decides a creation or a change of role | legitimate interest (separation of duties) | users, and people proposed as users |
| Notifications and tickets | send findings to e-mail, webhooks, trackers | legitimate interest | users named as contacts |

No processing is a profiling or an automated decision about a person.

## 2. What is stored, where, and for how long

Tables are the database's (`vectispire-rust/crates/vectispire-storage/schema/`). "Hourly purge" is the
housekeeping task every instance runs each hour (`housekeeping::turn`) — started with the control plane,
and checked as started by the test `the_maintenance_the_binary_starts_does_the_housekeeping`.

| Data | Where | Kept | Removed by |
|---|---|---|---|
| Username, e-mail address, display name, password hash, second-factor secret and backup codes, identity-provider subject, avatar URL | `t_user` | as long as the account exists | the account's deletion (§3) |
| Sessions: token hash, IP address, user agent, times | `t_session` | until the session ends; at most its absolute lifetime (12 h by default) | sign-out; the hourly purge past expiry; the account's deletion |
| Second-factor challenges: IP address, user agent | `t_mfa_challenge` | 5 minutes | the hourly purge; the deletion |
| Failed sign-in counters (keys hashed or holding the typed name, an address bucket) | `t_login_attempt`, `t_rate_window` | 30 minutes (twice the 15-minute window); a rate window until it closes | a successful sign-in clears its counters; the hourly purge |
| Known clients: a SHA-256 of the account and the client's address bucket | `t_sign_in_client` | 30 days after the last sign-in from it (`VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION`) | the hourly purge; the deletion |
| Audit log: actor (username), resource, description (may name people), IP address, user agent | `t_audit_log` | **the life of the installation** — see §2.1 | pseudonymised at the account's deletion |
| Attributions: the username of who triaged, approved, signed off, imported, created, requested | about fifty `*_by` columns (list: `erasure::ATTRIBUTIONS`) | as long as the record they are part of | pseudonymised at the account's deletion |
| Account requests: proposed username, e-mail address, display name; the proposed password's hash until the decision | `t_account_request` | pending: until decided; decided: the evidence window (`evidence_retention_days`, 400 days by default; 0 keeps them) | the decision clears the password hash; the hourly purge **(new in 2.0)**; the deletion |
| Gate verdicts: the calling pipeline's IP address, who asked | `t_gate_verdict` | the evidence window | the hourly purge |
| Grants, team memberships, API keys of the account | `t_user_target`, `t_team_member`, `t_api_key` | as long as the account | the deletion |
| Checklist contacts (an account named as a contact for a project and template, `(project_id, template_id, profile)` since V14) | `t_checklist_contact` | as long as the account | the deletion **(new in 2.0: Java left them)** |
| Messages to send (e-mail addresses of recipients, webhook payloads) | `t_outbox_message` | delivered: 7 days | the relay's hourly purge |
| Free text people type: triage comments and justifications, checklist answers, control owners | many tables | as long as the record | not searched automatically — see §3.3 |
| Signed documents: checklist statements and workbooks, report packages, exports | `t_checklist_document`, `t_report_document`, `t_report_export` | as long as the project | not rewritten — see §3.3 |

Outside the database:

- **the audit mirror** (`VECTISPIRE_AUDIT_MIRROR`), one JSON line per audit entry, holding the same
  personal fields. Its retention is the log collector's that ships it.
- **the SIEM**, which receives security events (sign-ins, refusals) with the actor and the address. Its
  retention is the SIEM's.
- **the backups** ([`BACKUP_AND_RESTORE_RUST.md`](BACKUP_AND_RESTORE_RUST.md)), which hold all of the above until they
  expire.
- **the process logs** (stdout): they name accounts on some errors; never a password or a token.

### 2.1 Why the audit log is not purged by age

Each entry carries the hash of the entry before it; deleting the oldest entries would make the next one
point at an entry that no longer exists, which the verification reports as a deletion — the very tampering
the chain is there to detect. And the log is the evidence the compliance frameworks ask for. So it is kept
for the life of the installation, and **the person is erased from it, not the entry**, when their account
is deleted (§3). An operator who must age the log out keeps the mirror for the retention they decide and
restores a fresh installation — a decision outside the tool.

## 3. Erasure: deleting an account

Deleting an account — by an administrator (`DELETE /api/v1/users/{id}`) or by the SCIM directory
(`DELETE /scim/v2/Users/{id}`) — erases the person **in one transaction**: either everything below
happens, or nothing does.

### 3.1 Deleted

The account row (names, address, password hash, second factor), its sessions, second-factor challenges,
grants, team memberships, API keys, the account requests about it or filed by it, the administration
gestures naming it, the clients it signed in from, and the checklist contacts it was.

### 3.2 Pseudonymised

What records an act stays, because it is evidence for others — the approver of a rule the person proposed,
the auditor of a checklist the person signed. The person's names are replaced by **`erased:<account id>`**:

- **every audit entry naming them**, by username, e-mail address or display name, as the actor, the
  resource or in the description. Where the person was the actor, the entry's IP address and user agent are
  removed; where an administrator acted on them, the administrator's are kept.
- **every attribution** (`*_by` columns): the username, or an API key's attribution of it
  (`alice (API key ci)`).
- **two free-text columns** known to hold names: a control's owner and a checklist template's draft authors.

The pseudonym is the same for all of the person's traces, so the record still shows that one person
proposed and another approved. Nothing in the database links it back to a name once the account row is
gone. It cannot be taken by a new account — `:` is not allowed in a username — so a person later given the
same username does not inherit the deleted person's decisions.

The deletion writes one audit entry, `USER_DELETED`, which names the account by its id and its pseudonym
only, and counts what was erased: `Account deleted: erased:42 — personal data erased: 118 audit entries and
6 attributions pseudonymised — seal sha256:…`.

**The audit chain still verifies.** An erased entry keeps its hash and its link: the following entry still
points at it, and a deletion next to it is still caught. Its content is no longer compared with its hash —
it was rewritten after being hashed — and it records which `USER_DELETED` entry erased it. The verification
(`GET /api/v1/audit-log/verify`) accepts an erased entry only when that entry exists in the chain and was
written after it, and reports the erased entries apart (`erased`, beside `verified` and `unverifiable`).

The deletion's entry also **seals** what was erased: its description ends with ` — seal sha256:…`, a digest
of every erased entry as it stands after the erasure, which the entry's own hash covers. The verification
compares the erased entries with the newest seal. An entry altered by hand and marked "erased" breaks the
chain, whether or not it names a real erasure, and so does an erased entry edited afterwards.

### 3.3 Not reached — to be handled by the operator

- **Free text written by people** — a triage comment saying "asked Alice", a checklist answer — is not
  searched: rewriting what people wrote would alter their evidence. Search it on request (§4) and edit it
  through the screens if it must go.
- **Signed documents** — checklist statements and workbooks, report packages — are kept as produced: a
  signed document that is rewritten no longer verifies. They are deleted with their project.
- **Copies outside the database**: the audit mirror, the SIEM, backups, the logs collected from stdout.
  Erasure requests must be passed on to whoever runs them. The mirror's comparison is by hash, and an
  erasure keeps the hash: an erased entry still matches its line in the mirror.
- **An account the identity provider or the directory recreates**: deleting it in Vectispire does not delete
  it there. Remove the person from the directory first.

### 3.4 Procedure for an erasure request (GDPR art. 17)

1. Check whether a legal obligation or a claim requires keeping the person's identity in the audit log
   (art. 17(3)(b) and (e)). If it does, do not delete the account yet: deactivate it (`PATCH
   /api/v1/users/{id}` with `{"active": false}`), which ends its sessions and keeps the record.
2. Remove the person from the identity provider or the SCIM directory, if they come from one.
3. Delete the account — the accounts screen, or `DELETE /api/v1/users/{id}`. Note the id: the pseudonym
   is `erased:<id>`.
4. Check the audit chain: `GET /api/v1/audit-log/verify` answers `intact: true`, and `erased` has grown.
5. Search the free text for the person's names (§4, step 4) and edit what must go.
6. Pass the request on to the mirror, the SIEM and the backups' owners.

## 4. Right of access (GDPR art. 15)

An administrator gathers what Vectispire holds about a person:

1. **The account**: `GET /api/v1/users` (the person's row: username, e-mail address, display name, role,
   state, second factor, sessions open) and `GET /api/v1/users/{id}/targets` (their grants).
2. **Their sessions** — the person themself: `GET /api/v1/me/sessions` (clients and addresses).
3. **The audit log**: `GET /api/v1/audit-log?user_id=<username>` for what they did, and
   `GET /api/v1/audit-log?search=<username>` (then the e-mail address, then the display name) for what names
   them, a page at a time (`limit` up to 500, `offset`).
4. **Attributions and free text**: the database's operator searches the `*_by` columns listed in
   `erasure::ATTRIBUTIONS` for the username, and the comment columns for the names.
5. The copies outside the database (§2), from whoever runs them.

Keep the answer as an export for the person; it is not stored by Vectispire.

## 5. Settings that change a retention

| Setting | Default | Governs |
|---|---|---|
| `VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION` (environment, ISO-8601 duration) | `P30D` | known clients |
| `evidence_retention_days` (settings screen) | 400 | gate verdicts, build SBOMs, compliance captures, decided account requests; 0 keeps them for ever |
| `retention_max_age_days`, `retention_keep_per_target` (settings screen) | 90, 10 | scans' raw payloads (no personal data) |
| Session lifetime (absolute, idle) | 12 h, 60 min | sessions |
