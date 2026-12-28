-- The audit chain's head, anchored by an RFC 3161 time-stamping authority (`domain::audit_anchor`,
-- `server::audit_anchoring`, ARCHITECTURE.md "Anchoring the audit chain").
--
-- One row per stamp obtained: the statement stamped — the count of chained entries and each head, as text —
-- its SHA-256, the TSA asked, the time the TSA states and the token it returned, verified against the pinned
-- TSA certificate before it was written. Nothing personal: hashes and a count. Rows are only ever added; an
-- anchor deleted is one the offline verifier no longer holds the log against, which is why the anchors are
-- also shipped in the evidence bundle and served to the auditor, who keeps their own copy.
create table t_audit_anchor (
    id ${id},
    anchored_at ${ts} not null,
    chained_entries bigint not null,
    heads ${text} not null,
    statement ${text} not null,
    imprint char(64) not null,
    tsa_url varchar(2048) not null,
    gen_time varchar(40) not null,
    token ${bytes} not null
);
