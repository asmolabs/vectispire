-- The audit entries of governance actions, held in the action's own transaction until they are chained
-- (`storage::platform::audit`, ARCHITECTURE.md "An action and its audit entry commit together").
--
-- The chain (`t_audit_log`) is appended under one lock across instances, `t_audit_chain_head`. Appending inside
-- the action's transaction would hold that lock for the whole action and line every triage, exception and
-- account change of every instance up behind it. Appending after the commit, as before, left a window: an
-- approval or a risk acceptance committed, then the process stopped, and no trace of it in the log (RC 1
-- review, A-4). So the action writes its entry here, in its transaction — it commits with the action or not at
-- all — and the entry is moved into the chain right after the commit, the row deleted in the chain's own
-- transaction: once, whichever instance does it. What a stopped process left here is chained by the next pass
-- of the `audit-held` job, at most a minute later.
--
-- The columns are the record's, not the entry's: truncation and hashing happen when it is chained. A row lives
-- seconds; one older than a few minutes means the job cannot write the chain, and the job says so.
create table t_audit_held (
    id char(36) not null primary key,
    held_at ${ts} not null,
    operation_type varchar(64) not null,
    resource_id ${text},
    description ${text} not null,
    user_id ${text},
    ip_address ${text},
    user_agent ${text},
    security_event varchar(64)
);
