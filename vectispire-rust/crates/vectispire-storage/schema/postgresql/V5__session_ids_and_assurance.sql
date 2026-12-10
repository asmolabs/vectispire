-- Two facts about a session that Java's `t_session` did not keep.
--
-- `public_id`: the id a person names one of their sessions by, on the "my sessions" screen (ASVS V7.5.2).
-- The key is the token's SHA-256, and the screen must never carry it: 128 random bits instead, in
-- lower-case hexadecimal. A session already open — a Java database's, converted — is given one here.
--
-- `second_factor`: whether the sign-in that opened the session proved a second factor — the account's
-- code or backup code, or the identity provider's stated one. An administrator's session without it may
-- only enrol a factor and sign out (ASVS V6.3.3). False on every session already open: an administrator
-- signs in again once, with the code, after this migration.
--
-- Written per engine for the backfill: MySQL's `random_bytes`, PostgreSQL's `gen_random_uuid`.
alter table t_session add column public_id varchar(32);
alter table t_session add column second_factor boolean not null default false;
update t_session set public_id = replace(gen_random_uuid()::text, '-', '');
alter table t_session alter column public_id set not null;
create unique index uk_session_public_id on t_session (public_id);
