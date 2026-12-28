-- An administrative account deleted, kept after the account is gone.
--
-- Under four-eyes, a change making an approver applies at once only when the acting administrator is
-- alone: no other administrative account, deactivated ones included, and none lowered out of an
-- administrative role within the independence window (`t_account_administration`). A deletion removed
-- the other administrator *and* every gesture recorded about it (that table's keys cascade), so an
-- administrator could delete the only other one and then create approvers alone. A deletion is therefore
-- recorded here, with no key on the deleted account: it counts like a lowering within the window.
--
-- `removed_by` is the account that deleted it, null for the directory (SCIM); not a foreign key either, so
-- that deleting the remover in turn does not erase the fact. Empty after a migration from Java, which
-- recorded no such thing.
create table t_administrator_removal (
    id ${id},
    removed_by bigint,
    held_role varchar(32) not null,
    occurred_at ${ts} not null
);
create index idx_administrator_removal_occurred on t_administrator_removal (occurred_at);
