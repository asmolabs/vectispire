-- Every accepted risk carries who asked for it, who approved it, and when (lot I §4, audit of 11/12/2026).
--
-- Until 2.1 an approver's own `not_affected` or `will_not_fix` settled at once, and with four-eyes switched off
-- anybody's did: the issue named one person, `triaged_by`, who was both the author and the approver. An auditor
-- testing the control reads two names or none. From 2.1 an exception always waits for a second person, and the
-- issue keeps both: the request (`triage_requested_by`, `triage_requested_at`) and its approval
-- (`triage_approved_by`, `triage_approved_at`, `triage_approval = 'four_eyes'`). The history keeps every step as
-- before; these columns are the decision standing now, which the register, the issue and the audit dossier read.
alter table t_issue
    add column triage_requested_by varchar(255),
    add column triage_requested_at ${ts},
    add column triage_approved_by varchar(255),
    add column triage_approved_at ${ts},
    add column triage_approval varchar(16);

-- A standing triage rule already names its approver (decision 0050); what it lacked is the word for how that
-- approval was obtained, so that a rule activated by its own proposer under 2.0 is never read as four-eyes.
alter table t_triage_rule add column approval varchar(16);

-- **The exceptions standing before 2.1 are kept, and called what they are**: approved before the four-eyes
-- record, by nobody this database can name as a second person — `legacy`, never `four_eyes`. Nothing is
-- rewritten: `triaged_by` and the history stay as they were, and no approver is invented from them, since a
-- `triaged_by` on a settled issue is its approver as often as its author. A Java database converted by
-- `vectispire migrate` reaches this file after its rows are copied, so its exceptions are marked the same way.
update t_issue set triage_approval = 'legacy'
 where triage_status in ('not_affected', 'will_not_fix');

-- A request still waiting was written by its author: the decision on the row is the request itself.
update t_issue set triage_requested_by = triaged_by, triage_requested_at = triaged_at
 where triage_status = 'pending_approval';

-- Every rule that was ever made active — standing, retired, revoked or lapsed — was approved under 2.0's rules,
-- which let an approver activate a rule alone. Its `approved_by` is kept as recorded; the approval is legacy.
update t_triage_rule set approval = 'legacy' where approved_at is not null;
