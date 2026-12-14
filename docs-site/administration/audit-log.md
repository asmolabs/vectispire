# Audit log

A hash-chained, tamper-evident record of what was done and by whom: each entry carries the previous one's hash, so a selective change or deletion is detected — not prevented.

!!! info "Who can read it"
    Administrators, the CISO, and the **Auditor** role — which reads this page and changes nothing
    anywhere. Before that role existed, opening the audit log to somebody meant also granting them
    the power to rewrite the policy they had come to check. The **Audit log reader** role reads
    this page and nothing else: not even the estate the auditor sees
    ([Roles](users-and-teams.md#roles)).

![The audit log: the chain verified intact, the entries that predate chaining counted apart, above three entries.](../assets/screens/en/audit-log.png)

## Why a chain

Each entry is chained to the one before it, so an entry cannot be altered or removed
without breaking the chain from that point on.

A plain audit table records what happened, provided nobody with database access wanted it
to say something else. A chain makes tampering **evident**, which is a materially different
claim — and it is the claim an auditor, an insurer or a customer's security team is
actually asking about.

The verification screen checks the chain and tells you where it breaks.

## The mirror

```bash
VECTISPIRE_AUDIT_MIRROR=/var/log/vectispire/audit.jsonl
```

Each entry is appended as one JSON line, **outside the database it watches**.

That is what closes the remaining gap. A chain inside the database detects tampering by
anyone who cannot rewrite the whole chain; a second copy outside it detects tampering by
someone who can. Point it at a path shipped to a log store you can append to but not edit.

Off means the log has one copy — and the verification screen says so, rather than implying
a guarantee it cannot make.

## Anchoring the chain with a time-stamping authority {#anchoring}

```bash
VECTISPIRE_AUDIT_TSA_URL=https://tsa.example.org/tsr
VECTISPIRE_AUDIT_TSA_CERT_FILE=/etc/vectispire/tsa-ca.pem
```

A chain shows a change in the middle; it cannot show **its newest entries deleted**, nor the whole log
rewritten by someone who holds the database — what remains is still a valid chain. With a time-stamping
authority (RFC 3161) configured, the control plane sends it the chain's head every hour
(`VECTISPIRE_AUDIT_ANCHOR_INTERVAL`), only when the head has moved, and keeps the token it answers: a third
party's signature, dated by it, over the head and the number of entries chained up to it.

A token is kept only once it verifies against the certificate pinned in `VECTISPIRE_AUDIT_TSA_CERT_FILE`
and carries the nonce sent; the request leaves through the same outbound door as every other, refused on a
private address unless `VECTISPIRE_AUDIT_TSA_ALLOW_PRIVATE=true`. No audit entry is written per anchor:
it would move the head it has just stamped.

The anchors are served to the audit log's readers at `GET /api/v1/audit-log/anchors`, and the evidence
bundle carries them as `16_audit_chain_anchors.json`. An auditor holds the exported log against them
offline, with nothing of the installation but the authority's certificate
([Auditor's guide](../guide/auditors.md)).

**Why a time-stamping authority, and not the SIEM.** The [SIEM](../integrations/siem.md) already receives
every security event, and stays the alarm when the chain breaks. But what it holds cannot be shown to an
auditor as a proof: its content is the SIEM operator's, not readable by a verifier, and its date is the
collector's. A time-stamp token is a small, self-contained signature anybody can check offline.

## Filtering

Three filters narrow the list, and only the list:

- **Operation** — one of the operations the log holds (`GET /api/v1/audit-log/operation-types`);
- **User** — the account's name, matched exactly;
- **Search** — words found in the description or the resource, case ignored, at most 200 characters.

The chain's verification above them is **never filtered**: it is the whole log's, so three entries left
on screen never read as three entries verified. If the list of operations cannot be read, the screen
says so beside the filter, and the user and the search still work.

## What to check, and when

- After any unexpected privilege change.
- Before exporting [compliance evidence](../guide/compliance.md).
- On a schedule, so the answer is not first sought on the day it matters.

## Related

[Users and teams](users-and-teams.md) · [History and evidence](../guide/history.md) — the
triage record, which is a different document for a different question.
