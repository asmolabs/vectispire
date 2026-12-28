-- What the scanned source wrote to silence a finding — `nosemgrep`, `gitleaks:allow`, `checkov:skip` —
-- kept on the finding and on its issue. The scanners used to obey such a comment and drop the finding,
-- and a scan that no longer saw it resolved its issue: a commit closed it, with no triage and no name.
-- The agent now reports it with this mark, so that a person decides.
--
-- Null on every row a Java database brings: Java dropped those findings, so none of its rows has one.
alter table t_finding add column suppressed_in_source varchar(500);
alter table t_issue add column suppressed_in_source varchar(500);
