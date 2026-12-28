# Users and teams

![Accounts and their roles, with the bootstrap account among them.](../assets/screens/en/users.png)

## Accounts

There is **no self-registration page**. An administrator creates every account.

The first one comes from the bootstrap variables at first start, and only when the user
table is empty — see [Installation](../getting-started/installation.md#the-first-account).
After that, both variables are ignored.

An account has an `is_active` flag. A deactivated account cannot sign in, and its history
stays intact — which is the point of deactivating rather than deleting one.

### The password-change requirement

An account created on the **Users** screen, one whose password an administrator resets, and the
bootstrap account must change their password at their next sign-in; until they do, every route but
the change-password one, the profile and signing out answers `403`. The list shows them as *Must
change its password*.

For an account the identity provider signs in — one bound to a provider subject, by the SCIM
directory or a first single sign-on — the requirement cannot be met: its owner does not know the
password it was given, and the change-password screen asks for that password. Accounts the directory
created on 0.10.0 or `v0.11.0-rc.1` are in that state. An administrator lifts it with the unlock
button on the account's row, after a confirmation.

- **The lift discards the local password.** Binding an account to a provider subject keeps the
  password it had, and the password sign-in still accepts it. Lifting the requirement replaces that
  password with one nobody knows, in the same change, so the account signs in through the provider
  only: a password an administrator typed stops working rather than staying valid for good. To give
  the account a password again, reset it — which sets the requirement again.
- **Its open sessions close.** A session held on the change-password screen may have been opened
  with that password; the account signs in again through the provider. Its API keys stay: none can
  have been issued while the requirement held.

- **Only for an account bound to the provider.** An account that signs in with its own password is
  refused (`400`): the requirement is what makes a password somebody else chose — an administrator,
  the bootstrap configuration — stop being a credential, and the account lifts it by changing the
  password. The button is not offered for it.
- **Never on one's own account**, and a superuser's only by a superuser, as for every other change to
  a superuser's account.
- **Recorded.** The audit log names who lifted it and for which account (`USER_UPDATED`), and the
  entry reaches the SIEM as an account change (`VECTI-SEC-010`).
- **Idempotent.** An account that owes nothing is answered as it is, with no change and no entry.

The route is `DELETE /api/v1/users/{id}/password-change-requirement`, for administrators.

### Resetting a second factor

An account whose owner lost the phone and the recovery codes, or that carries a factor its owner did
not enrol, gets it back from the shield button on its row (offered when a factor is enrolled).
Removing a factor otherwise needs a current code, which is exactly what such an owner lacks.

- **The factor is removed and the account's sessions close**: a factor somebody else enrolled came
  with a session of theirs. The account signs in with its password alone until it enrols again.
- **Its API keys stay.** If the account may be compromised, reset its password too: that revokes them.
- **Never on one's own account**, and a superuser's only by a superuser.
- **Recorded** as `USER_UPDATED`, and sent to the SIEM as an account change (`VECTI-SEC-010`).
- **Idempotent.** An account without a factor is answered as it is, with no entry.

The route is `DELETE /api/v1/users/{id}/second-factor`, for administrators.

### The e-mail address

An account's e-mail address is where a checklist's contact reminders are mailed. It is typed in the
creation form, optionally, and set, changed or cleared afterwards from the envelope button on the
account's row (since 1.0.0-rc.2).

- **Checked, not verified.** The address must read like `name@example.org` — one `@`, a dot in the
  domain, no spaces, commas or other separators — be at most 255 characters, and be held by no other
  account, letter case aside; otherwise `400` with the reason. Whether the mailbox exists only a sent
  reminder can tell.
- **An empty field clears it.** Resending the address the account holds changes nothing and records
  nothing.
- **Not on an account the SCIM directory writes.** The directory replaces the address at every
  synchronisation, so an address typed here would last until the next one: the dialog shows it
  read-only and says so, and the API answers `409` with the code `managed-by-directory`. Change it in
  the directory. An account is marked as the directory's by its first provisioning write from
  1.0.0-rc.2 on; one it provisioned before is marked by its next.
- **It grants nothing.** Nothing signs in or links an account by its address, so under four-eyes an
  address sent with a change that waits for approval applies at once, like an activation.
- **Recorded** as `USER_UPDATED` — *e-mail address set*, *changed* or *cleared* — without the address
  itself, and sent to the SIEM as an account change (`VECTI-SEC-010`).

The route is `PATCH /api/v1/users/{id}` with `email`, for administrators.

### Changes that wait for a second administrator

With [four-eyes approval](four-eyes.md) on, three gestures that would make an approver are **filed
for another administrator** instead of applied:

- creating an account with a role that approves — Security Champion, CISO, Administrator, Superuser;
- raising an account's role to one of those;
- resetting the password of an account that holds one.

The screen says the change is waiting, and lists it under **Pending account changes** at the top of
the page, with who asked and when. Another administrator approves or rejects it there; until then
nothing about the account has changed. The requester may reject their own request to withdraw it, but
**cannot approve it**, and nobody approves a change to their own account. The approval applies the
change as its approver would make it: an administrator cannot approve the creation of a superuser,
and a request whose account changed role in the meantime is refused as stale. The temporary password
typed with the request is kept only as a hash until the approval sets it, and the account must change
it at its next sign-in, as after any reset.

Activating, deactivating, granting targets and giving a role that approves nothing — User, Developer, Auditor, Audit
log reader — apply at once, as before: taking a privilege away must stay easy. A deactivation sent together with a
filed change applies at once too.

**Responding to a stolen credential**: the reset of an account that approves waits like any other,
so **deactivate the account first**. Deactivating closes its sessions and stops its API keys at once,
with nobody to wait for; reactivate it once the reset is approved.

**An administrator alone is not locked out.** With no other administrator — an installation whose
only account is the bootstrap superuser — the change applies at once, and its audit entry says no
second administrator was there. A deactivated administrator still counts, and so does one lowered out
of an administrative role recently: reactivate or restore one to approve. While a change to an account
waits, its password cannot be reset.
A request whose requester has since been deactivated or demoted cannot be approved.

**Restoring a role after a reset is not one administrator's.** A raise to a role that approves is
refused (`409`, `password-known-to-administrator`) when its requester — or, at the approval, its
approver — created the account or reset its password within the window: lowering a role, resetting
the password and raising it back would otherwise hand them an approver, and the request alone would not
show it. Another administrator files and approves it.

The directory (SCIM) may still grant Security Champion, outside this queue; see
[SSO](sso.md). And an approver the requester created, reset or re-roled recently
is refused, as for a triage — see [Four-eyes approval](four-eyes.md#an-approver-the-requester-administered).

Each request is recorded as `ACCOUNT_REQUEST_FILED`, then `ACCOUNT_REQUEST_APPROVED` or
`ACCOUNT_REQUEST_REJECTED`, beside the `USER_UPDATED` entry of the change itself, which names both
administrators. The routes are `GET /api/v1/account-requests`, and `POST
/api/v1/account-requests/{id}/approve` and `/reject`, for administrators; a filed change answers
`202` with the request.

## Roles

Roles decide what a person may **do**; teams decide what they may **see**. The two are independent
by design: granting a role does not widen someone's scope, except for the four roles that
explicitly carry a global one — Auditor, CISO / Security Lead,
Administrator and Superuser.

| Role | What it can do |
|---|---|
| **User** | Reads the findings of its own targets, exports them, and **fills in project checklists** — nothing else: no triage, no ticket, no rule. The role of a new account, and of every account that held it before Developer existed. |
| **Developer** | Sees and triages the findings of its own targets, opens tickets, proposes standing triage rules. Settles nothing alone: an exemption always waits for a champion, a CISO or an administrator, and a *fixed* too while four-eyes approval is on. Signs in with a second factor, since 2.0.0-rc.1: what it writes carries its name. Give it to whoever triages — an upgrade leaves those accounts User. |
| **Security Champion** | As above, and may approve a triage — but only within the scope its teams grant. |
| **Auditor** | Sees the whole estate and **changes nothing**, anywhere. Reads the audit log, the compliance evidence, the gate policy, the rule sets and the SIEM configuration. Approves no triage. |
| **CISO / Security Lead** | Sees the whole estate, approves triages, and **writes** governance: gate policies, rule sets, SIEM destination, licence policy, settings. Does not administer accounts. |
| **Administrator** | All of the above, plus accounts, teams, API keys, SSH keys and agents. |
| **Audit log reader** | Reads the audit log, its filters and its verification — **and nothing else**: no target, no finding, no governance, no setting. Every other screen and route answers it as if it did not exist (`404`, `no-such-route`); it manages its own password, second factor and sessions. Grants give it nothing. |
| **Superuser** | The platform governor: decides the rules the others act under — four-eyes approval, target visibility — and administers accounts, but **takes no triage decision** and imports no VEX. Created by the installation's bootstrap. |

**The auditor is worth a note.** It exists because "looking" and "being able to change" used to be
the same permission: the only way to open the audit log to someone was to also grant them the right
to rewrite the policy they had come to check. If you have to show your posture to an assessor, a
customer or an internal function, that is the role — not CISO.

**The audit log reader goes one step further.** The auditor sees the whole estate; checking what the
administrators did does not require that. Give this role to whoever reviews the audit trail — an internal
control function, a SOC analyst — when the estate's findings are none of their business. It is a
Vectispire 2 role: a Java installation has no account holding it. Like every role but User and Developer, single sign-on
does not bind it by name and the directory (SCIM) cannot grant it.

Hand out administrative roles sparingly: the audit log is only as meaningful as the number of
people who can change what it records.

**Only a superuser administers a superuser.** Granting or removing the role, resetting a
superuser's password, deactivating or deleting the account are refused to an administrator. The
separation rests on it: the account that can lift four-eyes is the one that cannot triage, and an
administrator able to make itself superuser would hold both halves. For the same reason **nobody
changes their own role**, up or down — another administrator has to.

## Teams and visibility

![Teams, each with its members, the targets it owns and its notification channel.](../assets/screens/en/teams.png)

Teams decide what a person can **see**. Targets are owned by teams, and every list, every
export and every trend series is narrowed by the reader's visibility — the dashboard's
backlog-over-time series included.

That narrowing is uniform on purpose. A view that quietly ignored it would let somebody
infer the shape of an estate they cannot open.

## What a grant names

A grant — to an account directly, or to a team — names one of three things:

| Kind | Covers |
|---|---|
| `repository` | that repository |
| `container` | that container image |
| `project` | every repository in the project **at the moment of each request** — see [Solutions and projects](solutions-and-projects.md) |

What a person sees is the **union** of everything granted to them directly and everything granted
to their teams. Joining a team never narrows what someone already had.

**A project grant follows the project.** A repository filed into the project after the grant was
made is visible to its holders as soon as it is filed; a repository moved out stops being visible
through that grant at the same moment. Nothing is re-granted, which is the point — and why moving a
repository between projects is audited as the access change it is.

There is no grant on a solution: grant each of its projects. A new grant naming a project, a
repository or an image that does not exist — or one the administrator granting cannot see — is
refused with `404`, the same answer in both cases, and the account's or team's grants stay as they
were. Deleting a project, a repository or an image revokes every grant naming it.

The grant lists of an account and of a team show each target by name — a project as
`Solution / Project` — and a target that has since been deleted as "deleted target". Such a grant
is kept when the list is saved again, so the list stays editable; remove it to revoke it. The access
dialogs on **Users** and **Teams** offer every project, as *Project — Solution / Project*, next to
the repositories and images.

## Unlabelled targets

A target belonging to no team is visible only to those who can see everything. It is worth
checking for these after a bulk import: an unowned target is one nobody is responsible for,
and its scans still count in nobody's dashboard.

## Related

- [Single sign-on](sso.md) — delegating authentication without delegating authorisation.
- [API keys](api-keys.md) — for machines rather than people.
- [Audit log](audit-log.md) — what gets recorded about all of this.
