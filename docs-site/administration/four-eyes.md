# Four-eyes approval

A control that makes a triage decision take two people: one to propose it, another to approve it.

Switch it on in **Settings → VEX triage and approval**. With it off, a triage decision by anyone
who may triage settles immediately. With it on, the same decision enters an approval queue and
only an approver settles it.

## What it is for

A triage decision is not a note. `not_affected` with a justification travels, unchanged, into the
signed CycloneDX, OpenVEX and CSAF documents handed to customers. The control exists so that the
strongest claim this product can publish about a vulnerability is not one person's click.

It covers the three statuses that **settle** an issue — take it out of the gate's way: `not_affected`,
`will_not_fix` (*Will not fix — risk accepted*) and `fixed`. An accepted risk does not claim the
product is safe — the documents keep saying it is exposed, with no fix planned — but it stops failing
builds until its review date, which is a decision of the same weight as a clearance
([decision 0041](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0041-will-not-fix-is-not-not-affected.md)). Under the rule, a request by somebody who may not approve is queued as
`pending_approval`, still counts against the gate, and reads *under investigation* in every VEX
format until it is granted.

## Granted as asked, or turned down

A queued request keeps the status it asked for — shown beside *pending approval* in the backlog and
in the [exceptions register](../guide/exceptions.md) — and the review date it proposed. The triage
dialog opens on both. An approver **grants that status or none**: approving a request for an accepted
risk as *not affected*, or a clearance as *fixed*, is refused (`409`,
`urn:vectispire:problem:triage-approval-differs`). Four eyes on a status the second pair chose would
be one pair of eyes on it — the requester never asked for it — and a *Won't Fix* granted as a
clearance is a signed "not exposed" nobody claimed.

An approver who disagrees **turns the request down** — back to *under review*, or *affected* — and
may then record their own decision, under their own name. The review date stays theirs to set: the
dialog offers the proposed one, and may be changed before granting. A request queued before this
was recorded (0.11.0) carries no status, and the approver chooses as before.

## Who approves, and who cannot

Approving is held by the roles that answer for the estate. The **platform governor** — the
bootstrap account — is deliberately **not** among them, and cannot triage at all.

That is the part worth understanding, because it is not an oversight. The governor is the one role
that can switch this control off. If it could also decide under the rule, the control would be
bypassable by one person in three moves: switch off, settle alone, switch back on, with a single
audit entry as the only trace. Removing the right to approve would not have closed that — the
service settles everyone's decision when the setting is off. What closes it is that **no role
holds both halves**: the one that can lift the rule cannot act under it.

## An approver the requester administered

Two names are not two people when the requester made the second one. With four-eyes on, an approval
is **refused when its requester, within the last 30 days, created the approver's account, reset its
password or changed its role** — an administrator who later asks for an exemption as an ordinary
account cannot have it approved by the account they just made, or whose password they typed. The
refusal is a `409` with the code `approver-not-independent`
(`urn:vectispire:problem:approver-not-independent`) and the members `gesture` (`created`,
`password_reset` or `role_changed`) and `windowDays`. Somebody else approves instead, or the same
account once the window has passed.

The window is **Approver independence window (days)** in **Settings → VEX triage and approval**,
30 unless set, and like the switch itself only the platform governor changes it; `0` switches the
check off, and it is at most 3650. It applies to every approval four-eyes asks for: triage
approvals, the
[account changes waiting for a second administrator](users-and-teams.md#changes-that-wait-for-a-second-administrator),
the sign-off of a project checklist, the publication and retirement of a checklist template version,
and the approval of a report plugin's manifest. For the last three the requester is whoever wrote the
work — every author of the checklist revision or the template draft, the account that registered the
manifest. The gestures are recorded from the upgrade to 1.0 on: one made before it is in the audit log
only.

Except for a triage, the question is asked both ways: an approver who created the requester's (or an
author's) account, reset its password or changed its role is refused too, since an account one made could
be one's own second name, writing the work one then approves. A triage asks it one way only, because its
approver could settle the issue directly anyway. With four-eyes off, nothing is checked — except for a
report plugin's manifest, which is approved under the rule it was registered under.

## Account changes take two administrators

With four-eyes on, creating an account with a role that approves, raising a role to one, and
resetting the password of an account that holds one wait for a second administrator, who approves or
rejects them on the Users screen —
[Users and teams](users-and-teams.md#changes-that-wait-for-a-second-administrator) describes the
queue. Without it, one administrator could make the second identity an approval needs.

## Switching it on requires that a second person exist

If no active account can approve, the server refuses to enable it. Without that guard, switching
it on where there is no approver puts every decision into a queue nobody can empty — a control
that blocks instead of controlling, and whose failure only shows at the first triage.

Create an administrator, a CISO or a security lead first.

It also refuses while **fewer than two active accounts can publish a checklist template** — the
platform governor, an administrator or a CISO. Under four-eyes a template version is published by
somebody other than its author, and writing it takes the same role: with a single such account,
every draft could be imported and none ever published. Create a second one first.
[Checklist templates](checklist-templates.md#5-publish) describes what the author of a draft is
told when the server refuses them as its publisher.

And it refuses while **fewer than two active accounts can approve** — an administrator, a CISO or a
security champion. Under four-eyes a project's checklist is signed off by an approver who wrote none
of it — who did not open it, answer or confirm a line, attach or withdraw a proof, nor submit it —
and approvers are often who fill checklists in: with a single one, whatever that approver answered
could be submitted and never signed off. Create a second one first.

The same count covers **report plugins**: under four-eyes a report plugin's manifest is approved by a
governance writer other than the platform governor who registered it, so the two accounts that let
templates be published let manifests be approved too
([Report plugins](report-plugins.md#registering-approving-switching-on)).

Switching it **off** stays possible either way: it is enabling that needs a second person.

## Signing a checklist off

A project's checklist is signed off by an approver. With four-eyes on, the server refuses the
sign-off by **any of the revision's authors** — the account that opened a fresh checklist, gave an
answer it holds, confirmed a carried line, attached or withdrew a proof, or submitted it, compared as
an account and as a name. Carrying answers over, by reopening or moving, is not writing.
The refusal is recorded in the audit log and sent to the SIEM (`VECTI-SEC-026`); a sign-off records
whether the rule applied. With four-eyes off, an approver may sign what they wrote.

## Decisions that arrive from a tracker

A ticket webhook can report a triage decision, and that decision never settles on its own —
whatever the tracker says. The route cannot hold a session, so it accepts nothing until a webhook
secret is configured; once it is, what arrives through it still goes to approval — the secret proves
the tracker sent the call, not that anybody looked at the vulnerability — and the audit entry
records the integration as the author with any claimed name kept beside it as reported data. A
tracker's refusal (*Won't Fix*, GitHub's *not planned*…) arrives as a request for `will_not_fix`, an
explicit false positive as one for `not_affected`; the approver grants that status or turns the
request down, and sets the review date. And an issue a person already settled is not moved by a ticket at all: the tracker's word is
recorded, and signalled as `VECTI-SEC-037` when it contradicts the decision
([Tracker tickets](../integrations/ticketing.md#inbound-webhook)).

## Standing triage rules {#standing-triage-rules}

A [standing triage rule](../guide/issues.md#standing-triage-rules) repeats a decision on every issue it
matches, so it is approved like that decision: with four-eyes on it waits for an approver independent of
its proposer, who may also refuse it — and the proposer may withdraw it meanwhile. A rule about
**secrets always takes two people**, four-eyes on or off. Activation is sent to the SIEM as
`VECTI-SEC-042`, retirement and revocation as `VECTI-SEC-043`, and every gesture is in the audit log.

## Related

- [Issues and triage](../guide/issues.md) — where a decision is proposed.
- [Users and teams](users-and-teams.md) — the roles and what each may do.
- [Checklist templates](checklist-templates.md) — a template version published by somebody other than its author.
- [Security checklists](../guide/security-checklists.md#5-sign-off) — a project's checklist signed off by somebody who wrote none of it.
- [SIEM](../integrations/siem.md#event-catalogue) — a checklist signed off (`VECTI-SEC-025`), a sign-off refused or a checklist returned (`VECTI-SEC-026`).
- [Audit log](audit-log.md) — where every decision and every setting change is recorded.
