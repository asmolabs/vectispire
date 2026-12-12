-- The backlog's order as a column the server can index (`storage::issues::page`), found by the 2.0 load test
-- (`vectispire-rust/load/`, `docs/en/LOAD_TEST_RUST.md`).
--
-- The list is read most severe first, then most recently seen, then by id. Severity is text, so that order was
-- `order by (case i.severity when 'critical' then 0 … end)`: an expression no index holds. Every page — the
-- first one, filtered or not — read every matching issue, whole rows, and sorted them to keep fifty: with
-- 100,000 issues, 80,000 rows read and sorted per click, 320 ms at the median under load and growing with the
-- backlog. Stored and indexed with the two columns that follow it, the first page is an index range read
-- that stops at the fiftieth row.
--
-- The expression is `issues::SEVERITY_RANK`'s, built from `Severity::ALL` in its declaration order, and a
-- unit test holds this file to it: a severity added without moving this column would sort in the wrong place.
-- Generated, so no write path sets it — the ingest, the triage, a Java database converted — and none can
-- forget to. On MySQL the comparison follows the column's collation, as the expression it replaces did.
alter table t_issue add column severity_rank integer generated always as (case severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 when 'low' then 3 when 'negligible' then 4 when 'unknown' then 5 else 6 end) stored;

create index idx_issue_state_rank_seen on t_issue (state, severity_rank, last_seen_at desc, id desc);
