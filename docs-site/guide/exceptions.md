# Exceptions

What somebody decided **not** to fix, and under what conditions.

This is the question an assessor asks first and no dashboard answers. Every other screen describes
what the estate contains; this one describes what was waived — and a green backlog means two
opposite things depending on which of the two produced it.

![The exceptions register: the lapsed and never-reviewed counters above the register itself, with one lapsed acceptance shown in full.](../assets/screens/en/exceptions.png)

## What counts as an exception

Two decisions, which say opposite things about the product:

- **Will not fix — risk accepted** — the vulnerability applies and the team decided not to fix it. It
  always carries a review date, and the VEX documents keep saying the product is exposed.
- **Not affected** — argued not to apply, with a VEX justification.

Both are counted as **granted** once settled; a request still waiting for an approver under
[four-eyes](../administration/four-eyes.md) is counted apart, as awaiting approval, and says what it
asks for — an acceptance, a clearance or a fix — which is the only status an approver can grant it
([Granted as asked, or turned down](../administration/four-eyes.md#granted-as-asked-or-turned-down)). An acceptance used to be recorded as *not affected* — with a justification
that could not be true of an exposed product — because there was no other status to record it under
([Accepting a risk](issues.md#accepting-a-risk)).

## Two people, by name {#two-people-by-name}

From 2.1 on an exception is **asked by one person and approved by another** — never the same, whatever
their role, whatever the four-eyes switch says ([Accepted risks: always four eyes](../administration/four-eyes.md#accepted-risks-always-four-eyes)).
Each row of the register says who asked and who approved, with both dates; a request still waiting says
so and **hides nothing** — the issue stays in the backlog, the gate and the SLAs until it is approved.
The requests waiting for a second person are listed in **Findings → Pending approvals**, where an approver
approves or turns them down and an author withdraws their own.

An exception granted before 2.1 is kept, marked **approved before 2.1, no second person recorded**: it is
never shown, counted or exported as a four-eyes approval. Re-approve it at its review, or revoke it.

At its review date an exception **lapses**: the issue returns under review, its approval cleared, and
counts again; the audit log records `ISSUE_TRIAGE_EXPIRED`.

## The two numbers that carry the screen

They are not the acceptances in force.

- **Lapsed** — granted for a period, the period has passed, nobody reopened them.
- **Never reviewed** — an acceptance nobody has opened since it was granted.

The second is the one that did not exist before. An acceptance confirmed every quarter and an
acceptance nobody has looked at since January read identically without it.

## Reviewing is the action that changes nothing

Confirming an exception changes neither its decision, nor its deadline, nor its author. The only
thing that moves is the **evidence that somebody looked** — which is what turns "nobody reviewed
this" into a dated fact.

An instance that never records a review is indistinguishable, in an audit, from one where the
risk was accepted once and forgotten.

Granting and reviewing are both reserved to the security lead.

## Extending needs a date {#extending-needs-a-date}

The server refuses an extension with no new deadline, and the screen refuses it before the
request leaves: an open-ended acceptance is not an acceptance, it is an abandonment with a
justification attached.

A new date is a new term for the risk, so **the person who asked for the exception does not extend it**:
another approver does (`400` otherwise). Confirming and revoking stay open to the requester.

## Colour follows meaning, not metric

"0 lapsed" in red was good news painted as an alarm. A table where good news is red teaches people
to ignore red, and then the red that matters becomes invisible too.

## Related

- [Issues and triage](issues.md) — where an exception is granted.
- [Statement of applicability](statement-of-applicability.md) — the declaration these exceptions sit under.
- [Audit log](../administration/audit-log.md#the-audit-dossier-of-a-period) — the signed dossier of a period, exceptions included.
